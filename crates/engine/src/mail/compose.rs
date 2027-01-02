//! Outbound mail composition, `AutomaticCopies`, preflight checks, and guarded
//! `send_message` / `reply_to_message` / `send_draft` entry points.

use std::collections::HashSet;

use bytes::Bytes;
use chrono::{DateTime, Duration, Utc};
use core_model::{
    AccountId, ActorKind, ApprovalRequest, AuditId, AutoReplySafety, CorvusError, DraftId,
    EmailAddress, Message, MessageId, SenderIdentity, ThreadId, hex_encode,
};
use mime_context::inbound::EmailAddress as MimeEmailAddress;
use mime_context::outbound::{
    ActorType, OutboundAttachment, OutboundMessageRequest, ReplyContext, build_outbound_mime,
};
use mime_context::preflight::{PreflightReport, run_preflight_checks};
use mime_context::signals::Importance;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use storage_core::{AutomationKind, AutomationState, ScheduledAutomation};
use uuid::Uuid;

use crate::drivers::{RawMimePayload, SentCopyPolicy};
use crate::guardrails::{
    GuardrailGate, MailOutboundVerifyInput, OutboundDecision, OutboundSubmission, VerifiedOutbound,
};
use crate::mail::ScopedMail;
use crate::mail::dispatch::ScheduledSendPayload;

/// Input to [`ScopedMail::preflight_message`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightInput {
    pub subject: String,
    pub body_text: String,
    pub attachment_count: usize,
}

/// Result of resolving a [`SenderIdentity`]'s automatic Cc/Bcc copies.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AutomaticCopies {
    pub auto_cc: Vec<EmailAddress>,
    pub auto_bcc: Vec<EmailAddress>,
    /// Where answers go, if the identity names another address.
    pub reply_to: Option<EmailAddress>,
}

/// Shared send control options (idempotency, undo delay, send-later, loop override).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendOptions {
    pub idempotency_key: Option<String>,
    pub undo_send_secs: Option<u32>,
    pub send_at: Option<DateTime<Utc>>,
    pub override_auto_reply_block: bool,
    pub importance: Importance,
    /// When `true` and the send is scheduled on a thread, automatically cancel the
    /// pending send if another human replies in that thread before dispatch.
    #[serde(default)]
    pub cancel_if_replied: bool,
}

impl Default for SendOptions {
    fn default() -> Self {
        Self {
            idempotency_key: None,
            undo_send_secs: None,
            send_at: None,
            override_auto_reply_block: false,
            importance: Importance::Normal,
            cancel_if_replied: false,
        }
    }
}

/// Full outbound mail send request.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SendMailRequest {
    pub from: Option<EmailAddress>,
    pub to: Vec<EmailAddress>,
    pub cc: Vec<EmailAddress>,
    pub bcc: Vec<EmailAddress>,
    pub reply_to: Vec<EmailAddress>,
    pub subject: String,
    pub body_markdown: String,
    pub body_html: Option<String>,
    pub attachments: Vec<OutboundAttachment>,
    pub reply_context: Option<ReplyContext>,
    pub reply_target_safety: Option<AutoReplySafety>,
    pub draft_id: Option<DraftId>,
    pub options: SendOptions,
}

/// Request payload for replying to an existing message.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReplyMailRequest {
    pub reply_all: bool,
    pub from: Option<EmailAddress>,
    pub extra_to: Vec<EmailAddress>,
    pub extra_cc: Vec<EmailAddress>,
    pub bcc: Vec<EmailAddress>,
    pub subject_override: Option<String>,
    pub body_markdown: String,
    pub body_html: Option<String>,
    pub attachments: Vec<OutboundAttachment>,
    pub options: SendOptions,
}

/// Outcome returned by [`ScopedMail::send_message`], [`ScopedMail::reply_to_message`],
/// and [`ScopedMail::send_draft`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SendMailOutcome {
    /// Immediately transmitted to the upstream mail driver.
    Sent {
        message_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        remote_message_id: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        remote_submission_id: Option<String>,
        audit_id: AuditId,
        sent_copy_filed: bool,
    },
    /// Accepted by an upstream server with server-side hold (e.g. JMAP `HOLDFOR`).
    HeldOnServer {
        message_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        remote_submission_id: Option<String>,
        held_until: DateTime<Utc>,
        audit_id: AuditId,
    },
    /// Queued locally into `ScheduledAutomation` for Undo-Send or Send-Later.
    Scheduled {
        automation_id: String,
        message_id: String,
        run_at: DateTime<Utc>,
        audit_id: AuditId,
    },
    /// Intercepted by `SendMode::ApprovalQueue`; awaiting headless human/admin approval.
    ApprovalRequired(ApprovalRequest),
    /// Transport dropped ambiguously (e.g. post-dot timeout); parked as `MaybeSent`
    /// so background workers never silently duplicate-send.
    MaybeSent {
        automation_id: String,
        message_id: String,
        reason: String,
        audit_id: AuditId,
    },
}

impl ScopedMail {
    /// Runs empty-subject, unfilled-placeholder, and multilingual forgotten-attachment checks.
    #[must_use]
    pub fn preflight_message(&self, input: &PreflightInput) -> PreflightReport {
        run_preflight_checks(&input.subject, &input.body_text, input.attachment_count)
    }

    /// Resolves automatic `Cc` and `Bcc` copies configured on the matching [`SenderIdentity`].
    pub async fn resolve_automatic_copies(
        &self,
        from_address: &str,
    ) -> Result<AutomaticCopies, CorvusError> {
        let identities = self
            .engine
            .storage()
            .mail
            .list_sender_identities(self.account.id)
            .await?;
        let Some(identity) = match_sender_identity(&identities, from_address) else {
            return Ok(AutomaticCopies::default());
        };
        Ok(AutomaticCopies {
            auto_cc: identity
                .auto_cc
                .iter()
                .map(|addr| EmailAddress::new(addr.clone()))
                .collect(),
            auto_bcc: identity
                .auto_bcc
                .iter()
                .map(|addr| EmailAddress::new(addr.clone()))
                .collect(),
            reply_to: identity.reply_to.clone().map(EmailAddress::new),
        })
    }

    /// The sender of mail that names none: the default identity, or else the account itself.
    pub(crate) async fn default_sender(&self) -> Result<EmailAddress, CorvusError> {
        let identities = self
            .engine
            .storage()
            .mail
            .list_sender_identities(self.account.id)
            .await?;
        let default = identities
            .into_iter()
            .find(|identity| identity.is_default && identity.delivery_enabled);
        Ok(match default {
            Some(identity) => EmailAddress {
                name: identity
                    .display_name
                    .or_else(|| Some(self.account.display_name.clone())),
                address: identity.email,
            },
            None => EmailAddress::with_name(
                self.account.display_name.clone(),
                self.account.primary_email.clone(),
            ),
        })
    }

    /// Returns who a reply to `parent` goes to, as `(to, cc)`, leaving out the account itself.
    pub(crate) async fn reply_recipients(
        &self,
        parent: &Message,
        reply_all: bool,
    ) -> Result<(Vec<EmailAddress>, Vec<EmailAddress>), CorvusError> {
        let identities = self
            .engine
            .storage()
            .mail
            .list_sender_identities(self.account.id)
            .await?;
        let is_own = |address: &EmailAddress| {
            let address = address.address.trim();
            address.eq_ignore_ascii_case(self.account.primary_email.trim())
                || identities
                    .iter()
                    .any(|identity| address.eq_ignore_ascii_case(identity.email.trim()))
        };
        let wrote_it = !parent.from.is_empty() && parent.from.iter().all(is_own);
        let to = if wrote_it && !parent.to.is_empty() {
            // Answering your own message writes to the same people again.
            parent.to.clone()
        } else if !parent.reply_to.is_empty() {
            parent.reply_to.clone()
        } else {
            parent.from.clone()
        };
        let mut cc = Vec::new();
        if reply_all {
            let others: Vec<EmailAddress> = parent
                .to
                .iter()
                .chain(&parent.cc)
                .filter(|address| !is_own(address))
                .cloned()
                .collect();
            merge_unique_addresses(&mut cc, &to, &others);
        }
        Ok((to, cc))
    }

    /// Composes RFC 5322 MIME, merges `AutomaticCopies`, passes `GuardrailGate`, and
    /// dispatches immediately, via JMAP `HOLDFOR`, via `ScheduledAutomation`, or into
    /// `ApprovalQueue`.
    pub async fn send_message(
        &self,
        mut req: SendMailRequest,
    ) -> Result<SendMailOutcome, CorvusError> {
        let from = match req.from.take() {
            Some(from) => from,
            None => self.default_sender().await?,
        };

        let auto_copies = self.resolve_automatic_copies(&from.address).await?;
        merge_unique_addresses(&mut req.cc, &req.to, &auto_copies.auto_cc);
        merge_unique_addresses(&mut req.bcc, &req.to, &auto_copies.auto_bcc);
        if req.reply_to.is_empty() {
            req.reply_to.extend(auto_copies.reply_to);
        }

        let now = Utc::now();
        let requested_undo_secs = req
            .options
            .undo_send_secs
            .unwrap_or(self.principal.guardrails.undo_send_secs);

        // Compute deterministic request digest BEFORE minting random Message-ID / Date so
        // exact retries with the same `Idempotency-Key` replay cleanly while changed
        // payloads are rejected with `idempotency.payload_mismatch`.
        let payload_sha256 =
            canonical_send_payload_sha256(self.account.id, &from, requested_undo_secs, &req);

        let envelope_recipients: Vec<String> = req
            .to
            .iter()
            .chain(&req.cc)
            .chain(&req.bcc)
            .map(|a| a.address.clone())
            .collect();

        let submission_id = Some(format!("sub_{}", Uuid::now_v7()));
        let mime_req = OutboundMessageRequest {
            from: to_mime_addr(&from),
            to: req.to.iter().map(to_mime_addr).collect(),
            cc: req.cc.iter().map(to_mime_addr).collect(),
            bcc: req.bcc.iter().map(to_mime_addr).collect(),
            reply_to: req.reply_to.iter().map(to_mime_addr).collect(),
            subject: req.subject,
            text_body: Some(req.body_markdown),
            html_body: req.body_html,
            attachments: req.attachments,
            calendar_invite: None,
            reply_context: req.reply_context,
            submission_id: submission_id.clone(),
            message_id: None,
            actor_type: to_mime_actor(self.principal.actor_kind),
            importance: req.options.importance,
            use_format_flowed: false,
            strip_bcc_from_wire: true,
        };

        let built = build_outbound_mime(&mime_req).map_err(|err| CorvusError::Validation {
            code: "mail.compose_invalid".to_owned(),
            detail: err.to_string(),
        })?;

        let driver_caps = self.mail_driver().map(|d| d.capabilities());
        let sent_copy_policy = match &driver_caps {
            Some(caps) if caps.submission_auto_files_sent => SentCopyPolicy::AutoFiledByServer,
            _ => SentCopyPolicy::AppendToSent,
        };

        let send_later_secs = req
            .options
            .send_at
            .map(|at| (at - now).num_seconds().max(0))
            .and_then(|s| u32::try_from(s).ok())
            .unwrap_or(0);
        let delay_secs = send_later_secs.max(requested_undo_secs);

        let cancel_if_replied = req.options.cancel_if_replied;
        let use_server_hold = delay_secs > 0
            && req.options.send_at.is_none()
            && !cancel_if_replied
            && driver_caps.as_ref().is_some_and(|c| {
                c.supports_server_held_send
                    && c.quirks
                        .max_held_send_secs
                        .is_none_or(|max| delay_secs <= max)
            });

        let raw_payload = RawMimePayload {
            raw_mime: Bytes::from(built.raw_mime),
            from,
            envelope_recipients,
            message_id: built.message_id,
            subject: built.subject,
            in_reply_to: built.in_reply_to,
            references: built.references,
            thread_hint: built.thread_id,
            submission_id,
            hold_for_secs: use_server_hold.then_some(delay_secs),
            sent_copy_policy,
        };
        let idempotency_key = req.options.idempotency_key.clone();

        let submission = OutboundSubmission {
            raw_mime: raw_payload,
            draft_id: req.draft_id,
            idempotency_key: idempotency_key.clone(),
            payload_sha256,
            undo_send_secs: requested_undo_secs,
            send_at: req.options.send_at,
        };

        let decision = GuardrailGate::verify_mail_outbound(
            self.engine.storage(),
            &self.principal,
            &self.effective,
            MailOutboundVerifyInput {
                account_id: self.account.id,
                submission,
                reply_target_safety: req.reply_target_safety,
                override_auto_reply_block: req.options.override_auto_reply_block,
            },
        )
        .await?;

        match decision {
            OutboundDecision::IdempotentReplay(cached) => {
                serde_json::from_value::<SendMailOutcome>(cached).map_err(|err| {
                    CorvusError::Internal {
                        detail: format!("failed to decode cached idempotent send outcome: {err}"),
                    }
                })
            }
            OutboundDecision::ApprovalRequired(approval) => {
                let outcome = SendMailOutcome::ApprovalRequired(approval);
                self.complete_idempotency_if_present(idempotency_key.as_deref(), &outcome)
                    .await?;
                Ok(outcome)
            }
            OutboundDecision::Verified(verified) => {
                if delay_secs > 0 && !use_server_hold {
                    let result = self
                        .enqueue_local_scheduled_send(verified, delay_secs, cancel_if_replied)
                        .await;
                    if result.is_err() {
                        self.fail_idempotency_if_present(idempotency_key.as_deref())
                            .await;
                    }
                    return result;
                }

                let draft_id = verified.payload().draft_id;
                let raw_witness = GuardrailGate::into_raw_mime_witness(verified);
                self.dispatch_verified_raw(raw_witness, draft_id, idempotency_key.as_deref(), None)
                    .await
            }
        }
    }

    async fn enqueue_local_scheduled_send(
        &self,
        verified: VerifiedOutbound<OutboundSubmission>,
        delay_secs: u32,
        cancel_if_replied: bool,
    ) -> Result<SendMailOutcome, CorvusError> {
        let audit_id = verified.audit_id();
        let stamp_auto_submitted = verified.stamp_auto_submitted();
        let submission = verified.into_payload();
        let message_id = submission.raw_mime.message_id.clone();

        let now = Utc::now();
        let run_at = submission
            .send_at
            .unwrap_or_else(|| now + Duration::seconds(i64::from(delay_secs)));
        let encoded =
            serde_json::to_vec(&submission.raw_mime).map_err(|e| CorvusError::Internal {
                detail: format!("failed to serialize scheduled send payload: {e}"),
            })?;
        let storage = self.engine.storage();
        let mut thread_id = submission
            .raw_mime
            .thread_hint
            .as_deref()
            .and_then(|hint| hint.parse::<ThreadId>().ok());
        if thread_id.is_none()
            && let Some(draft_id) = submission.draft_id
            && let Some(draft) = storage.mail.get_draft(draft_id).await?
        {
            thread_id = draft.thread_id;
        }
        let blob = storage.blobs.put_bytes(Bytes::from(encoded)).await?;
        let automation_id = format!("aut_{}", Uuid::now_v7());
        let job = ScheduledAutomation {
            id: automation_id.clone(),
            account_id: self.account.id,
            kind: if submission.draft_id.is_some() {
                AutomationKind::SendDraft
            } else {
                AutomationKind::SendMessage
            },
            state: AutomationState::Pending,
            run_at,
            payload_json: serde_json::to_value(ScheduledSendPayload {
                blob_sha256: blob.sha256,
                audit_id,
                stamp_auto_submitted,
                draft_id: submission.draft_id,
                idempotency_key: submission.idempotency_key.clone(),
                cancel_if_replied,
                thread_id,
                scheduled_at: Some(now),
            })
            .map_err(|e| CorvusError::Internal {
                detail: format!("failed to encode automation payload: {e}"),
            })?,
            attempt: 0,
            max_attempts: 3,
            claim_token: None,
            claim_expires_at: None,
            last_error: None,
            created_at: now,
            updated_at: now,
        };
        storage.workflows.enqueue_automation(&job).await?;
        self.emit_event(
            "outbox.scheduled",
            "automation",
            &automation_id,
            serde_json::json!({
                "automation_id": automation_id,
                "message_id": message_id,
                "run_at": run_at,
                "audit_id": audit_id,
            }),
        )
        .await?;
        let outcome = SendMailOutcome::Scheduled {
            automation_id,
            message_id,
            run_at,
            audit_id,
        };
        self.complete_idempotency_if_present(submission.idempotency_key.as_deref(), &outcome)
            .await?;
        Ok(outcome)
    }

    /// Composes and sends a reply to `parent_message_id`, enforcing visibility,
    /// RFC 5322 4-rule threading, and RFC 3834 auto-reply loop safety automatically.
    pub async fn reply_to_message(
        &self,
        parent_message_id: MessageId,
        req: ReplyMailRequest,
    ) -> Result<SendMailOutcome, CorvusError> {
        let parent = self.get_message(parent_message_id).await?;
        let reply_context = reply_context_from_message(&parent);
        let parent_subject = reply_context.parent_subject.clone();

        let (mut to, mut cc) = self.reply_recipients(&parent, req.reply_all).await?;
        merge_unique_addresses(&mut to, &[], &req.extra_to);
        merge_unique_addresses(&mut cc, &to, &req.extra_cc);

        self.send_message(SendMailRequest {
            from: req.from,
            to,
            cc,
            bcc: req.bcc,
            reply_to: Vec::new(),
            subject: req.subject_override.unwrap_or(parent_subject),
            body_markdown: req.body_markdown,
            body_html: req.body_html,
            attachments: req.attachments,
            reply_context: Some(reply_context),
            reply_target_safety: Some(parent.signals.auto_reply_safety),
            draft_id: None,
            options: req.options,
        })
        .await
    }

    /// Sends an existing mutable [`core_model::Draft`] and removes it once dispatched.
    pub async fn send_draft(
        &self,
        draft_id: DraftId,
        options: SendOptions,
    ) -> Result<SendMailOutcome, CorvusError> {
        let draft = self.get_draft(draft_id).await?;
        self.require(
            self.draft_write_permission(&draft),
            "mail.drafts.send",
            "draft",
            Some(&draft_id.to_string()),
        )
        .await?;

        let mut reply_context = None;
        let mut reply_target_safety = None;
        if let Some(parent_id) = draft.in_reply_to_message_id
            && let Some(parent) = self.engine.storage().mail.get_message(parent_id).await?
        {
            let virtual_ids = self.virtual_container_ids().await?;
            self.assert_message_visible(&parent, &virtual_ids)?;
            reply_context = Some(reply_context_from_message(&parent));
            reply_target_safety = Some(parent.signals.auto_reply_safety);
        }

        self.send_message(SendMailRequest {
            from: draft.from,
            to: draft.to,
            cc: draft.cc,
            bcc: draft.bcc,
            reply_to: Vec::new(),
            subject: draft.subject,
            body_markdown: draft.body_markdown,
            body_html: draft.body_html,
            attachments: self.outbound_draft_attachments(draft.id).await?,
            reply_context,
            reply_target_safety,
            draft_id: Some(draft.id),
            options,
        })
        .await
    }
}

fn reply_context_from_message(parent: &Message) -> ReplyContext {
    ReplyContext {
        parent_message_id: parent
            .rfc_message_id
            .clone()
            .unwrap_or_else(|| format!("<{}@corvus.local>", parent.id)),
        parent_references: parent.references.clone(),
        parent_subject: parent.subject.clone().unwrap_or_default(),
        thread_id: Some(parent.thread_id.to_string()),
    }
}

fn canonical_send_payload_sha256(
    account_id: AccountId,
    from: &EmailAddress,
    undo_send_secs: u32,
    req: &SendMailRequest,
) -> String {
    let mut hasher = Sha256::new();
    let hash_field = |h: &mut Sha256, tag: &[u8], bytes: &[u8]| {
        h.update(tag);
        h.update((bytes.len() as u64).to_be_bytes());
        h.update(bytes);
    };
    let hash_addrs = |h: &mut Sha256, tag: &[u8], addrs: &[EmailAddress]| {
        h.update(tag);
        h.update((addrs.len() as u64).to_be_bytes());
        for a in addrs {
            hash_field(h, b"n", a.name.as_deref().unwrap_or("").as_bytes());
            hash_field(h, b"a", a.address.trim().to_ascii_lowercase().as_bytes());
        }
    };

    hash_field(&mut hasher, b"acc", account_id.to_string().as_bytes());
    hash_addrs(&mut hasher, b"from", std::slice::from_ref(from));
    hash_addrs(&mut hasher, b"to", &req.to);
    hash_addrs(&mut hasher, b"cc", &req.cc);
    hash_addrs(&mut hasher, b"bcc", &req.bcc);
    hash_addrs(&mut hasher, b"rto", &req.reply_to);
    hash_field(&mut hasher, b"subj", req.subject.as_bytes());
    hash_field(&mut hasher, b"md", req.body_markdown.as_bytes());
    hash_field(
        &mut hasher,
        b"html",
        req.body_html.as_deref().unwrap_or("").as_bytes(),
    );

    hasher.update(b"atts");
    hasher.update((req.attachments.len() as u64).to_be_bytes());
    for att in &req.attachments {
        hash_field(&mut hasher, b"fn", att.filename.as_bytes());
        hash_field(&mut hasher, b"ct", att.mime_type.as_bytes());
        hash_field(&mut hasher, b"data", &att.bytes);
    }

    if let Some(rc) = &req.reply_context {
        hash_field(&mut hasher, b"rc_p", rc.parent_message_id.as_bytes());
        hash_field(&mut hasher, b"rc_s", rc.parent_subject.as_bytes());
        hash_field(
            &mut hasher,
            b"rc_t",
            rc.thread_id.as_deref().unwrap_or("").as_bytes(),
        );
        hasher.update((rc.parent_references.len() as u64).to_be_bytes());
        for r in &rc.parent_references {
            hash_field(&mut hasher, b"rc_r", r.as_bytes());
        }
    }
    if let Some(did) = req.draft_id {
        hash_field(&mut hasher, b"draft", did.to_string().as_bytes());
    }
    hasher.update(b"undo");
    hasher.update(undo_send_secs.to_be_bytes());
    if let Some(at) = req.options.send_at {
        hash_field(&mut hasher, b"at", at.to_rfc3339().as_bytes());
    }
    hasher.update(b"cir");
    hasher.update([u8::from(req.options.cancel_if_replied)]);

    hex_encode(&hasher.finalize())
}

fn match_sender_identity<'a>(
    identities: &'a [SenderIdentity],
    from_address: &str,
) -> Option<&'a SenderIdentity> {
    let lower = from_address.trim().to_ascii_lowercase();
    if let Some(exact) = identities
        .iter()
        .find(|id| id.delivery_enabled && id.email.trim().to_ascii_lowercase() == lower)
    {
        return Some(exact);
    }

    let (_, domain) = lower.split_once('@')?;
    identities.iter().find(|id| {
        if !id.delivery_enabled || !id.is_wildcard {
            return false;
        }
        let pattern = id.email.trim().to_ascii_lowercase();
        pattern
            .split_once('@')
            .is_some_and(|(local, pat_domain)| local == "*" && pat_domain == domain)
    })
}

fn merge_unique_addresses(
    target: &mut Vec<EmailAddress>,
    exclude: &[EmailAddress],
    additions: &[EmailAddress],
) {
    let mut seen: HashSet<String> = target
        .iter()
        .chain(exclude)
        .map(|a| a.address.trim().to_ascii_lowercase())
        .collect();
    for addr in additions {
        let key = addr.address.trim().to_ascii_lowercase();
        if !key.is_empty() && seen.insert(key) {
            target.push(addr.clone());
        }
    }
}

fn to_mime_addr(addr: &EmailAddress) -> MimeEmailAddress {
    MimeEmailAddress {
        name: addr.name.clone(),
        address: addr.address.clone(),
    }
}

const fn to_mime_actor(kind: ActorKind) -> ActorType {
    match kind {
        ActorKind::Human => ActorType::Human,
        ActorKind::Automation => ActorType::Automation,
        ActorKind::AiAgent => ActorType::AiAgent,
    }
}
