//! Unified 5-Backend Vacation / Out-of-Office (`OooService`).
//!
//! Dispatches [`VacationResponderConfig`] cleanly across all 5 backends:
//! 1. **JMAP VacationResponse** (RFC 8621 `VacationResponse/get` & `set`)
//! 2. **Gmail Vacation Settings** (`users/me/settings/vacation`)
//! 3. **MS Graph Automatic Replies** (`/me/mailboxSettings` `automaticRepliesSetting`)
//! 4. **ManageSieve `vacation` Extension** (RFC 5230 script synthesis)
//! 5. **Local Corvus Responder Fallback** — strictly guarded by RFC 3834
//!    [`AutoReplySafety`], per-sender deduplication window + atomic
//!    `WorkflowAndLeaseStore::compare_and_swap_auto_reply` CAS, and
//!    [`GuardrailGate::verify_mail_outbound`] (`VerifiedOutbound`) with mandatory
//!    `Auto-Submitted: auto-replied` header.

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Duration, Utc};
use core_model::{
    AccountId, ApprovalRequest, AutoReplyConfig, AutoReplySafety, CorvusError,
    EffectivePermissions, EmailAddress, Message, MessageCategory, Principal, ResourceDomain,
};
use engine::{
    DriverCtx, GuardrailGate, MailOutboundVerifyInput, OutboundDecision, OutboundSubmission,
    RawMimePayload, SendResult, SentCopyPolicy, ServerRulesDriver, VerifiedOutbound,
};
use serde::{Deserialize, Serialize};
use storage_core::{StorageBundle, SyncCheckpoint};
use uuid::Uuid;

use crate::drivers::{GmailFiltersDriver, GraphRulesDriver, JmapSieveDriver, ManageSieveDriver};
use crate::transport::sha256_hex;

/// Identifies which of the 5 vacation/OOO backends handles an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OooBackendKind {
    JmapVacation,
    GmailVacation,
    GraphAutomaticReplies,
    ManageSieveVacation,
    LocalFallback,
}

/// Concrete backend handle bound inside [`OooService`].
#[derive(Clone)]
pub enum OooBackend {
    JmapVacation(Arc<JmapSieveDriver>),
    GmailVacation(Arc<GmailFiltersDriver>),
    GraphAutomaticReplies(Arc<GraphRulesDriver>),
    ManageSieveVacation(Arc<ManageSieveDriver>),
    /// Generic [`ServerRulesDriver`] adapter (for custom or capability-discovered backends).
    ServerDriver {
        kind: OooBackendKind,
        driver: Arc<dyn ServerRulesDriver>,
    },
    /// Local Corvus responder fallback guarded by RFC 3834 + CAS dedup + `GuardrailGate`.
    LocalFallback,
}

impl OooBackend {
    #[must_use]
    pub const fn kind(&self) -> OooBackendKind {
        match self {
            Self::JmapVacation(_) => OooBackendKind::JmapVacation,
            Self::GmailVacation(_) => OooBackendKind::GmailVacation,
            Self::GraphAutomaticReplies(_) => OooBackendKind::GraphAutomaticReplies,
            Self::ManageSieveVacation(_) => OooBackendKind::ManageSieveVacation,
            Self::ServerDriver { kind, .. } => *kind,
            Self::LocalFallback => OooBackendKind::LocalFallback,
        }
    }

    fn as_server_driver(&self) -> Option<&dyn ServerRulesDriver> {
        match self {
            Self::JmapVacation(d) => Some(d.as_ref()),
            Self::GmailVacation(d) => Some(d.as_ref()),
            Self::GraphAutomaticReplies(d) => Some(d.as_ref()),
            Self::ManageSieveVacation(d) => Some(d.as_ref()),
            Self::ServerDriver { driver, .. } => Some(driver.as_ref()),
            Self::LocalFallback => None,
        }
    }
}

/// Unified vacation / out-of-office responder configuration across all 5 backends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VacationResponderConfig {
    pub account_id: AccountId,
    pub enabled: bool,
    pub subject: String,
    pub body_text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_html: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub starts_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ends_at: Option<DateTime<Utc>>,
    pub contacts_only: bool,
    pub internal_only: bool,
    pub min_interval_days: u32,
    pub saved_at: DateTime<Utc>,
    /// Own account email addresses used by local fallback to prevent self-reply loops.
    #[serde(default)]
    pub own_addresses: Vec<String>,
    /// Allowed internal domains when `internal_only == true` in local fallback mode.
    #[serde(default)]
    pub internal_domains: Vec<String>,
}

impl VacationResponderConfig {
    /// Projects into canonical [`core_model::AutoReplyConfig`] for storage and server drivers.
    #[must_use]
    pub fn to_auto_reply_config(&self) -> AutoReplyConfig {
        AutoReplyConfig {
            account_id: self.account_id,
            enabled: self.enabled,
            subject: self.subject.clone(),
            body_text: self.body_text.clone(),
            body_html: self.body_html.clone(),
            starts_at: self.starts_at,
            ends_at: self.ends_at,
            contacts_only: self.contacts_only,
            internal_only: self.internal_only,
            min_interval_days: self.min_interval_days,
            saved_at: self.saved_at,
        }
    }
}

impl From<AutoReplyConfig> for VacationResponderConfig {
    fn from(cfg: AutoReplyConfig) -> Self {
        Self {
            account_id: cfg.account_id,
            enabled: cfg.enabled,
            subject: cfg.subject,
            body_text: cfg.body_text,
            body_html: cfg.body_html,
            starts_at: cfg.starts_at,
            ends_at: cfg.ends_at,
            contacts_only: cfg.contacts_only,
            internal_only: cfg.internal_only,
            min_interval_days: cfg.min_interval_days,
            saved_at: cfg.saved_at,
            own_addresses: Vec::new(),
            internal_domains: Vec::new(),
        }
    }
}

/// Optional dispatcher consuming the unforgeable [`VerifiedOutbound<OutboundSubmission>`]
/// witness minted by [`GuardrailGate::verify_mail_outbound`] for local OOO replies.
#[async_trait]
pub trait LocalOooDispatcher: Send + Sync {
    async fn dispatch_verified(
        &self,
        ctx: &DriverCtx,
        outbound: VerifiedOutbound<OutboundSubmission>,
    ) -> Result<SendResult, CorvusError>;
}

/// Parameters for evaluating and dispatching a local Corvus OOO fallback reply.
pub struct LocalOooInboundRequest<'a> {
    pub inbound_message: &'a Message,
    pub headers: &'a BTreeMap<String, Vec<String>>,
    pub from_identity: EmailAddress,
    pub own_addresses: &'a [String],
    pub internal_domains: &'a [String],
    pub now: DateTime<Utc>,
}

/// Result of running the Local Corvus Responder Fallback on an inbound message.
#[derive(Debug)]
pub enum LocalOooOutcome {
    /// Auto-reply is disabled or outside its `[starts_at, ends_at]` schedule window.
    SkippedInactive,
    /// Blocked by RFC 3834 loop-prevention safety rules (bulk/list/auto-submitted/own address).
    SkippedUnsafe { reasons: Vec<String> },
    /// Sender is outside `internal_domains` when `internal_only == true`.
    SkippedExternalSender,
    /// Already replied to this sender within `min_interval_days`.
    SkippedDeduplicated { last_sent_at: DateTime<Utc> },
    /// Lost optimistic `compare_and_swap_auto_reply` race to another worker.
    SkippedConcurrentCas,
    /// Passed `GuardrailGate::verify_mail_outbound`; caller holds the witness (when no dispatcher passed).
    Verified(VerifiedOutbound<OutboundSubmission>),
    /// Dispatched via the supplied [`LocalOooDispatcher`] after guardrail verification.
    Dispatched(SendResult),
    /// Intercepted by `SendMode::ApprovalQueue`.
    ApprovalRequired(ApprovalRequest),
    /// Replayed from an already-completed idempotency key.
    IdempotentReplay(serde_json::Value),
}

/// Unified 5-backend Out-of-Office / Vacation responder service.
#[derive(Clone)]
pub struct OooService {
    backend: OooBackend,
}

impl OooService {
    #[must_use]
    pub const fn new(backend: OooBackend) -> Self {
        Self { backend }
    }

    #[must_use]
    pub const fn backend_kind(&self) -> OooBackendKind {
        self.backend.kind()
    }

    /// Reads the effective vacation configuration from the upstream server backend (1–4)
    /// or from `WorkflowAndLeaseStore::get_auto_reply` for [`OooBackend::LocalFallback`] (5).
    pub async fn get_config(
        &self,
        storage: &StorageBundle,
        ctx: &DriverCtx,
    ) -> Result<Option<VacationResponderConfig>, CorvusError> {
        if let Some(driver) = self.backend.as_server_driver() {
            let remote = driver.get_auto_reply(ctx).await?;
            return Ok(remote.map(VacationResponderConfig::from));
        }
        let local = storage.workflows.get_auto_reply(ctx.account_id).await?;
        Ok(local.map(VacationResponderConfig::from))
    }

    /// Persists `config` atomically using `WorkflowAndLeaseStore::compare_and_swap_auto_reply`
    /// and synchronizes it to the active server backend (when not [`OooBackend::LocalFallback`]).
    ///
    /// Returns `Ok(false)` on a `saved_at` CAS conflict without mutating the remote server.
    pub async fn set_config(
        &self,
        storage: &StorageBundle,
        ctx: &DriverCtx,
        config: &VacationResponderConfig,
        expected_saved_at: Option<DateTime<Utc>>,
    ) -> Result<bool, CorvusError> {
        let auto_cfg = config.to_auto_reply_config();
        let swapped = storage
            .workflows
            .compare_and_swap_auto_reply(&auto_cfg, expected_saved_at)
            .await?;
        if !swapped {
            return Ok(false);
        }
        if let Some(driver) = self.backend.as_server_driver() {
            driver.set_auto_reply(ctx, &auto_cfg).await?;
        }
        Ok(true)
    }

    /// Evaluates and dispatches a **Local Corvus Responder Fallback** auto-reply for an
    /// inbound message, strictly enforcing:
    /// 1. Active schedule window (`starts_at <= now <= ends_at`)
    /// 2. RFC 3834 [`AutoReplySafety`] loop prevention (bulk, list, precedence, auto-submitted,
    ///    bounces, system senders, own addresses)
    /// 3. Per-sender deduplication window (`min_interval_days`) + atomic
    ///    `WorkflowAndLeaseStore::compare_and_swap_auto_reply` CAS fence
    /// 4. [`GuardrailGate::verify_mail_outbound`] (`VerifiedOutbound`) with mandatory
    ///    `Auto-Submitted: auto-replied` header!
    pub async fn handle_inbound_local_fallback(
        &self,
        storage: &StorageBundle,
        ctx: &DriverCtx,
        principal: &Principal,
        effective: &EffectivePermissions,
        req: &LocalOooInboundRequest<'_>,
        dispatcher: Option<&dyn LocalOooDispatcher>,
    ) -> Result<LocalOooOutcome, CorvusError> {
        let Some(current) = storage.workflows.get_auto_reply(ctx.account_id).await? else {
            return Ok(LocalOooOutcome::SkippedInactive);
        };
        if !current.enabled {
            return Ok(LocalOooOutcome::SkippedInactive);
        }
        if let Some(start) = current.starts_at
            && req.now < start
        {
            return Ok(LocalOooOutcome::SkippedInactive);
        }
        if let Some(end) = current.ends_at
            && req.now > end
        {
            return Ok(LocalOooOutcome::SkippedInactive);
        }

        let mut effective_own: Vec<String> = req.own_addresses.to_vec();
        if !effective_own.iter().any(|a| {
            a.trim()
                .eq_ignore_ascii_case(req.from_identity.address.trim())
        }) {
            effective_own.push(req.from_identity.address.clone());
        }

        let safety = evaluate_rfc3834_safety(req.inbound_message, req.headers, &effective_own);
        if !safety.allowed {
            return Ok(LocalOooOutcome::SkippedUnsafe {
                reasons: safety.block_reasons,
            });
        }

        let Some(reply_target) = safety.recommended_reply_target.clone() else {
            return Ok(LocalOooOutcome::SkippedUnsafe {
                reasons: vec!["missing_reply_target".to_owned()],
            });
        };

        if current.internal_only
            && !is_internal_sender(
                &reply_target,
                req.internal_domains,
                &req.from_identity.address,
            )
        {
            return Ok(LocalOooOutcome::SkippedExternalSender);
        }

        // Per-sender deduplication window via durable SyncCheckpoint under ResourceDomain::Rules.
        let sender_norm = reply_target.trim().to_ascii_lowercase();
        let dedup_key = format!("ooo_dedup:{}", sha256_hex(sender_norm.as_bytes()));
        let window_days = i64::from(current.min_interval_days.max(1));

        if let Some(cp) = storage
            .workflows
            .get_sync_checkpoint(ctx.account_id, ResourceDomain::Rules, &dedup_key)
            .await?
            && let Ok(last_sent) = DateTime::parse_from_rfc3339(&cp.cursor)
        {
            let last_utc = last_sent.with_timezone(&Utc);
            if req.now - last_utc < Duration::days(window_days) {
                return Ok(LocalOooOutcome::SkippedDeduplicated {
                    last_sent_at: last_utc,
                });
            }
        }

        // Atomic CAS fence via `compare_and_swap_auto_reply` advancing `saved_at`.
        let mut bumped = current.clone();
        let next_saved_at = if req.now > current.saved_at {
            req.now
        } else {
            current.saved_at + Duration::milliseconds(1)
        };
        bumped.saved_at = next_saved_at;
        let cas_won = storage
            .workflows
            .compare_and_swap_auto_reply(&bumped, Some(current.saved_at))
            .await?;
        if !cas_won {
            return Ok(LocalOooOutcome::SkippedConcurrentCas);
        }

        // Build RFC 5322 + RFC 3834 auto-reply MIME with mandatory `Auto-Submitted: auto-replied`.
        let reply_subject = if current.subject.trim().is_empty() {
            let orig = req.inbound_message.subject.as_deref().unwrap_or("");
            format!("Auto: {orig}")
        } else {
            current.subject.clone()
        };
        let message_id = format!("<ooo-{}@corvus.local>", Uuid::now_v7());
        let raw_mime_bytes = build_auto_reply_mime(
            &req.from_identity,
            &reply_target,
            &reply_subject,
            &current.body_text,
            &message_id,
            req.inbound_message.rfc_message_id.as_deref(),
        );
        let payload_sha256 = sha256_hex(&raw_mime_bytes);
        let idempotency_key = format!(
            "ooo:{}:{}:{}",
            ctx.account_id,
            req.inbound_message.id,
            &sha256_hex(sender_norm.as_bytes())[..12]
        );

        let submission = OutboundSubmission {
            raw_mime: RawMimePayload {
                raw_mime: raw_mime_bytes,
                from: req.from_identity.clone(),
                envelope_recipients: vec![reply_target.clone()],
                message_id,
                subject: reply_subject,
                in_reply_to: req.inbound_message.rfc_message_id.clone(),
                references: req.inbound_message.references.clone(),
                thread_hint: Some(req.inbound_message.thread_id.to_string()),
                submission_id: Some(format!("sub_{}", Uuid::now_v7())),
                hold_for_secs: None,
                sent_copy_policy: SentCopyPolicy::None,
            },
            draft_id: None,
            idempotency_key: Some(idempotency_key),
            payload_sha256,
            undo_send_secs: 0,
            send_at: None,
        };

        let decision = GuardrailGate::verify_mail_outbound(
            storage,
            principal,
            effective,
            MailOutboundVerifyInput {
                account_id: ctx.account_id,
                submission,
                reply_target_safety: Some(safety),
                override_auto_reply_block: false,
            },
        )
        .await?;

        // Persist per-sender dedup checkpoint after guardrail acceptance.
        storage
            .workflows
            .upsert_sync_checkpoint(&SyncCheckpoint {
                account_id: ctx.account_id,
                domain: ResourceDomain::Rules,
                scope_key: dedup_key,
                cursor: req.now.to_rfc3339(),
                updated_at: req.now,
            })
            .await?;

        match decision {
            OutboundDecision::Verified(witness) => {
                if let Some(disp) = dispatcher {
                    let sent = disp.dispatch_verified(ctx, witness).await?;
                    Ok(LocalOooOutcome::Dispatched(sent))
                } else {
                    Ok(LocalOooOutcome::Verified(witness))
                }
            }
            OutboundDecision::ApprovalRequired(approval) => {
                Ok(LocalOooOutcome::ApprovalRequired(approval))
            }
            OutboundDecision::IdempotentReplay(cached) => {
                Ok(LocalOooOutcome::IdempotentReplay(cached))
            }
        }
    }
}

/// Evaluates strict RFC 3834 loop-prevention safety for an inbound message.
///
/// Blocks replies to:
/// - Pre-flagged unsafe messages (`message.signals.auto_reply_safety.allowed == false`)
/// - Non-personal categories (`MailingList`, `BulkMarketing`, `AutoReplyVacation`, `BounceDsn`,
///   `ReadReceiptMdn`, `AbuseFeedbackReport`)
/// - `Auto-Submitted` header with any value other than `no`
/// - `Precedence` header matching `bulk`, `junk`, `list`, or `auto_reply`
/// - Mailing-list headers (`List-Id`, `List-Unsubscribe`, `List-Post`, `List-Help`, `List-Owner`,
///   `List-Subscribe`)
/// - `X-Auto-Response-Suppress` (`All`, `OOF`, `AutoReply`) or `X-Loop`
/// - Null `Return-Path: <>` (bounces)
/// - Empty sender, own addresses, or system/noreply addresses
#[must_use]
pub fn evaluate_rfc3834_safety(
    message: &Message,
    headers: &BTreeMap<String, Vec<String>>,
    own_addresses: &[String],
) -> AutoReplySafety {
    let mut reasons = Vec::new();

    if !message.signals.auto_reply_safety.allowed {
        if message.signals.auto_reply_safety.block_reasons.is_empty() {
            reasons.push("signal_auto_reply_unsafe".to_owned());
        } else {
            reasons.extend(message.signals.auto_reply_safety.block_reasons.clone());
        }
    }

    match message.signals.category {
        MessageCategory::PersonalOrDirect | MessageCategory::TransactionalNotification => {}
        other => reasons.push(format!("category_blocked:{other:?}")),
    }

    if message.signals.list.is_some() {
        reasons.push("list_signal_present".to_owned());
    }

    // Header checks (case-insensitive across map keys).
    let header_vals = |target: &str| -> Vec<&str> {
        headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(target))
            .flat_map(|(_, vals)| vals.iter().map(String::as_str))
            .collect()
    };

    for val in header_vals("auto-submitted") {
        let norm = val.trim().to_ascii_lowercase();
        if !norm.is_empty() && norm != "no" {
            reasons.push(format!("auto_submitted:{norm}"));
        }
    }

    for val in header_vals("precedence") {
        let norm = val.trim().to_ascii_lowercase();
        if matches!(
            norm.as_str(),
            "bulk" | "junk" | "list" | "auto_reply" | "auto-reply"
        ) {
            reasons.push(format!("precedence:{norm}"));
        }
    }

    for list_hdr in [
        "list-id",
        "list-unsubscribe",
        "list-post",
        "list-help",
        "list-owner",
        "list-subscribe",
    ] {
        if !header_vals(list_hdr).is_empty() {
            reasons.push(format!("header_present:{list_hdr}"));
        }
    }

    for val in header_vals("x-auto-response-suppress") {
        let lower = val.to_ascii_lowercase();
        if lower.contains("all") || lower.contains("oof") || lower.contains("autoreply") {
            reasons.push("x_auto_response_suppress".to_owned());
        }
    }

    if !header_vals("x-loop").is_empty() {
        reasons.push("x_loop_present".to_owned());
    }

    for val in header_vals("return-path") {
        let stripped = val
            .trim()
            .trim_matches(|c: char| c == '<' || c == '>' || c.is_ascii_whitespace());
        if stripped.is_empty() {
            reasons.push("null_return_path".to_owned());
        }
    }

    // Check every `From` address against `own_addresses` so spoofed/retargeted `Reply-To`
    // headers cannot cause self-reply loops.
    for from_addr in &message.from {
        let from_norm = from_addr.address.trim();
        if !from_norm.is_empty()
            && own_addresses
                .iter()
                .any(|own| own.trim().eq_ignore_ascii_case(from_norm))
        {
            reasons.push("own_address_loop".to_owned());
            break;
        }
    }

    // Determine reply target (`Reply-To` or `From`) and check own/system/malformed addresses.
    let target = message
        .reply_to
        .first()
        .or_else(|| message.from.first())
        .map(|a| a.address.trim().to_owned());

    match &target {
        None => reasons.push("missing_sender_address".to_owned()),
        Some(addr) if addr.is_empty() => reasons.push("empty_sender_address".to_owned()),
        Some(addr) => {
            if addr
                .bytes()
                .any(|b| b < 0x20 || b == 0x7f || b.is_ascii_whitespace())
                || !addr.contains('@')
            {
                reasons.push("invalid_reply_target".to_owned());
            }
            let lower = addr.to_ascii_lowercase();
            if own_addresses
                .iter()
                .any(|own| own.trim().eq_ignore_ascii_case(&lower))
                && !reasons.iter().any(|r| r == "own_address_loop")
            {
                reasons.push("own_address_loop".to_owned());
            }
            if let Some((local, _)) = lower.split_once('@')
                && matches!(
                    local,
                    "mailer-daemon"
                        | "postmaster"
                        | "noreply"
                        | "no-reply"
                        | "donotreply"
                        | "do-not-reply"
                        | "bounce"
                        | "bounces"
                        | "autoresponder"
                )
            {
                reasons.push(format!("system_sender:{local}"));
            }
        }
    }

    AutoReplySafety {
        allowed: reasons.is_empty(),
        block_reasons: reasons,
        recommended_reply_target: target,
    }
}

fn is_internal_sender(sender: &str, internal_domains: &[String], own_address: &str) -> bool {
    let Some((_, sender_domain)) = sender.trim().rsplit_once('@') else {
        return false;
    };
    if !internal_domains.is_empty() {
        return internal_domains
            .iter()
            .any(|d| sender_domain.eq_ignore_ascii_case(d.trim()));
    }
    own_address
        .rsplit_once('@')
        .is_some_and(|(_, own_dom)| sender_domain.eq_ignore_ascii_case(own_dom))
}

/// Builds an RFC 5322 auto-reply message carrying the mandatory RFC 3834
/// `Auto-Submitted: auto-replied` header.
fn build_auto_reply_mime(
    from: &EmailAddress,
    to: &str,
    subject: &str,
    body_text: &str,
    message_id: &str,
    in_reply_to: Option<&str>,
) -> Bytes {
    let sanitize_hdr = |s: &str| s.replace(['\r', '\n', '\0'], " ");
    let from_hdr = match &from.name {
        Some(name) if !name.is_empty() => {
            format!(
                "\"{}\" <{}>",
                sanitize_hdr(name)
                    .replace('\\', "\\\\")
                    .replace('"', "\\\""),
                sanitize_hdr(&from.address)
            )
        }
        _ => sanitize_hdr(&from.address),
    };
    let mut mime = String::new();
    mime.push_str("Auto-Submitted: auto-replied\r\n");
    mime.push_str("Precedence: auto_reply\r\n");
    mime.push_str(&format!("From: {from_hdr}\r\n"));
    mime.push_str(&format!("To: {}\r\n", sanitize_hdr(to)));
    mime.push_str(&format!("Subject: {}\r\n", sanitize_hdr(subject)));
    mime.push_str(&format!("Message-ID: {}\r\n", sanitize_hdr(message_id)));
    if let Some(irt) = in_reply_to {
        mime.push_str(&format!("In-Reply-To: {}\r\n", sanitize_hdr(irt)));
    }
    mime.push_str("MIME-Version: 1.0\r\n");
    mime.push_str("Content-Type: text/plain; charset=utf-8\r\n");
    mime.push_str("\r\n");
    mime.push_str(body_text);
    Bytes::from(mime)
}
