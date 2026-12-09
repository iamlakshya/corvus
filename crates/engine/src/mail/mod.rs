//! Account-scoped mail operations (`ScopedMail`): container/label CRUD, strict
//! container-intersection visibility filtering, deduplicated `ThreadContext`,
//! reversible 7-day triage, draft CAS ownership handoff, outbound send/reply/
//! preflight/scheduling, and 3-stage cross-account transfers.

pub mod compose;
pub mod containers;
pub mod dispatch;
pub mod drafts;
pub mod transfers;
pub mod triage;
pub mod undo;

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use core_model::{
    AccountId, AttachmentMeta, AuditEntry, AuditId, ConnectedAccount, Container, ContainerId,
    CorvusError, EffectivePermissions, EmailAddress, EventSeqId, Keyword, Message, MessageId,
    MessageSignals, Page, PermissionSet, Principal, Thread, ThreadId, VerificationCode,
};
use serde::{Deserialize, Serialize};
use storage_core::{AuditUndoOp, MessageListFilter, NewOutboxEvent, ThreadListFilter};

use crate::drivers::{DriverCtx, MailDriver};
use crate::guardrails::policy_denied_error;
use crate::workspace::CorvusEngine;

pub use compose::{
    AutomaticCopies, PreflightInput, ReplyMailRequest, SendMailOutcome, SendMailRequest,
    SendOptions,
};
pub use drafts::{DraftInput, DraftPatch};
pub use transfers::TransferRequest;
pub use triage::{MarkAllReadReceipt, MarkAllReadScope, TriageReceipt};

/// Single chronological turn inside a deduplicated [`ThreadContext`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThreadContextTurn {
    pub message_id: MessageId,
    pub from: Vec<EmailAddress>,
    pub to: Vec<EmailAddress>,
    pub cc: Vec<EmailAddress>,
    pub sent_at: Option<DateTime<Utc>>,
    pub received_at: DateTime<Utc>,
    pub keywords: Vec<Keyword>,
    /// Context-engineered active reply Markdown without O(N^2) quoted-chain bloat.
    pub latest_markdown: String,
    pub signals: MessageSignals,
    pub attachments: Vec<AttachmentMeta>,
}

/// Deduplicated, LLM/client-ready conversation projection built by
/// [`ScopedMail::build_thread_context`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThreadContext {
    pub thread_id: ThreadId,
    pub account_id: AccountId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub participants: Vec<EmailAddress>,
    pub turns: Vec<ThreadContextTurn>,
    pub attachments: Vec<AttachmentMeta>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_verification_code: Option<VerificationCode>,
    pub message_count: usize,
    pub unread_count: usize,
}

/// Pre-resolved, policy-enforcing handle for mail operations on a single [`ConnectedAccount`].
#[derive(Clone)]
pub struct ScopedMail {
    pub(crate) engine: CorvusEngine,
    pub(crate) principal: Principal,
    pub(crate) account: ConnectedAccount,
    pub(crate) effective: EffectivePermissions,
}

impl ScopedMail {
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

    #[must_use]
    pub const fn account(&self) -> &ConnectedAccount {
        &self.account
    }

    #[must_use]
    pub const fn effective_permissions(&self) -> EffectivePermissions {
        self.effective
    }

    #[must_use]
    pub const fn principal(&self) -> &Principal {
        &self.principal
    }

    pub(crate) fn driver_ctx(&self) -> DriverCtx {
        DriverCtx::new(self.account.id, Arc::clone(self.engine.runtime()))
    }

    pub(crate) fn mail_driver(&self) -> Option<Arc<dyn MailDriver>> {
        self.engine.drivers().mail_driver(self.account.id)
    }

    pub(crate) async fn require(
        &self,
        required: PermissionSet,
        operation: &str,
        resource_kind: &str,
        resource_id: Option<&str>,
    ) -> Result<(), CorvusError> {
        if let Err(layer) = self.effective.require(required) {
            let cap_name = required.single_capability_name();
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
                required_capability: cap_name.map(ToOwned::to_owned),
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
                format!("operation '{operation}' requires capability"),
            ));
        }
        Ok(())
    }

    pub(crate) async fn record_allowed_audit(
        &self,
        operation: &str,
        resource_kind: &str,
        resource_id: Option<&str>,
        required_capability: Option<&str>,
        undo_op: Option<AuditUndoOp>,
    ) -> Result<AuditId, CorvusError> {
        let audit_id = undo_op
            .as_ref()
            .map_or_else(AuditId::new_v7, |u| u.audit_id);
        let entry = AuditEntry {
            id: audit_id,
            principal_id: self.principal.id,
            actor_kind: self.principal.actor_kind,
            account_id: Some(self.account.id),
            operation: operation.to_owned(),
            resource_kind: resource_kind.to_owned(),
            resource_id: resource_id.map(ToOwned::to_owned),
            allowed: true,
            violated_layer: None,
            required_capability: required_capability.map(ToOwned::to_owned),
            undoable: undo_op.is_some(),
            undone_at: None,
            occurred_at: Utc::now(),
        };
        self.engine
            .storage()
            .accounts
            .append_audit(&entry, undo_op.as_ref())
            .await?;
        Ok(audit_id)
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

    pub(crate) async fn virtual_container_ids(&self) -> Result<BTreeSet<ContainerId>, CorvusError> {
        let containers = self
            .engine
            .storage()
            .mail
            .list_containers(self.account.id)
            .await?;
        Ok(containers
            .into_iter()
            .filter(Container::is_virtual)
            .map(|c| c.id)
            .collect())
    }

    pub(crate) fn assert_message_visible(
        &self,
        msg: &Message,
        virtual_ids: &BTreeSet<ContainerId>,
    ) -> Result<(), CorvusError> {
        if msg.account_id != self.account.id
            || !self
                .principal
                .scope
                .is_message_visible(&msg.container_ids, virtual_ids)
        {
            return Err(CorvusError::NotFound {
                resource: "message",
                id: msg.id.to_string(),
            });
        }
        Ok(())
    }

    // ── Messages, Threads & Deduplicated ThreadContext ───────────────────

    pub async fn list_messages(
        &self,
        mut filter: MessageListFilter,
    ) -> Result<Page<Message>, CorvusError> {
        self.require(
            PermissionSet::MAIL_READ,
            "mail.messages.list",
            "message",
            None,
        )
        .await?;

        if let Some(cid) = filter.container_id
            && !self.principal.scope.is_container_visible(cid)
        {
            return Ok(Page::empty());
        }

        filter.account_ids = vec![self.account.id];
        let virtual_ids = self.virtual_container_ids().await?;
        let page = self.engine.storage().mail.list_messages(&filter).await?;

        let visible: Vec<Message> = page
            .items
            .into_iter()
            .filter(|m| {
                self.principal
                    .scope
                    .is_message_visible(&m.container_ids, &virtual_ids)
            })
            .collect();
        let total = Some(visible.len() as u64);
        Ok(Page::new(visible, page.next_cursor, total))
    }

    pub async fn get_message(&self, message_id: MessageId) -> Result<Message, CorvusError> {
        self.require(
            PermissionSet::MAIL_READ,
            "mail.messages.get",
            "message",
            Some(&message_id.to_string()),
        )
        .await?;

        let msg = self
            .engine
            .storage()
            .mail
            .get_message(message_id)
            .await?
            .ok_or_else(|| CorvusError::NotFound {
                resource: "message",
                id: message_id.to_string(),
            })?;

        let virtual_ids = self.virtual_container_ids().await?;
        self.assert_message_visible(&msg, &virtual_ids)?;
        Ok(msg)
    }

    pub async fn list_threads(
        &self,
        mut filter: ThreadListFilter,
    ) -> Result<Page<Thread>, CorvusError> {
        self.require(
            PermissionSet::MAIL_READ,
            "mail.threads.list",
            "thread",
            None,
        )
        .await?;

        if let Some(cid) = filter.container_id
            && !self.principal.scope.is_container_visible(cid)
        {
            return Ok(Page::empty());
        }

        filter.account_ids = vec![self.account.id];
        let virtual_ids = self.virtual_container_ids().await?;
        let mail_store = &self.engine.storage().mail;
        let page = mail_store.list_threads(&filter).await?;

        let mut visible_threads = Vec::with_capacity(page.items.len());
        for mut thread in page.items {
            let msgs = mail_store
                .list_messages(&MessageListFilter {
                    account_ids: vec![self.account.id],
                    thread_id: Some(thread.id),
                    include_virtual: true,
                    limit: 500,
                    ..MessageListFilter::default()
                })
                .await?;
            let visible_msgs: Vec<Message> = msgs
                .items
                .into_iter()
                .filter(|m| {
                    self.principal
                        .scope
                        .is_message_visible(&m.container_ids, &virtual_ids)
                })
                .collect();
            if visible_msgs.is_empty() {
                continue;
            }
            thread.message_ids = visible_msgs.iter().map(|m| m.id).collect();
            thread.message_count = u32::try_from(visible_msgs.len()).unwrap_or(u32::MAX);
            thread.unread_count = u32::try_from(
                visible_msgs
                    .iter()
                    .filter(|m| !m.keywords.contains(&Keyword::Seen))
                    .count(),
            )
            .unwrap_or(u32::MAX);
            visible_threads.push(thread);
        }

        let total = Some(visible_threads.len() as u64);
        Ok(Page::new(visible_threads, page.next_cursor, total))
    }

    pub async fn get_thread(&self, thread_id: ThreadId) -> Result<Thread, CorvusError> {
        self.require(
            PermissionSet::MAIL_READ,
            "mail.threads.get",
            "thread",
            Some(&thread_id.to_string()),
        )
        .await?;

        let mail_store = &self.engine.storage().mail;
        let mut thread = mail_store
            .get_thread(thread_id)
            .await?
            .filter(|t| t.account_id == self.account.id)
            .ok_or_else(|| CorvusError::NotFound {
                resource: "thread",
                id: thread_id.to_string(),
            })?;

        let virtual_ids = self.virtual_container_ids().await?;
        let msgs = mail_store
            .list_messages(&MessageListFilter {
                account_ids: vec![self.account.id],
                thread_id: Some(thread_id),
                include_virtual: true,
                limit: 500,
                ..MessageListFilter::default()
            })
            .await?;

        let visible_msgs: Vec<Message> = msgs
            .items
            .into_iter()
            .filter(|m| {
                self.principal
                    .scope
                    .is_message_visible(&m.container_ids, &virtual_ids)
            })
            .collect();

        if visible_msgs.is_empty() {
            return Err(CorvusError::NotFound {
                resource: "thread",
                id: thread_id.to_string(),
            });
        }

        thread.message_ids = visible_msgs.iter().map(|m| m.id).collect();
        thread.message_count = u32::try_from(visible_msgs.len()).unwrap_or(u32::MAX);
        Ok(thread)
    }

    /// Builds a deduplicated, context-engineered [`ThreadContext`] using each message's
    /// sliced `latest_markdown` turn, deduplicated participants, extracted OTP/signals,
    /// and attachments — eliminating O(N^2) quoted reply bloat.
    pub async fn build_thread_context(
        &self,
        thread_id: ThreadId,
    ) -> Result<ThreadContext, CorvusError> {
        self.require(
            PermissionSet::MAIL_READ,
            "mail.threads.context",
            "thread",
            Some(&thread_id.to_string()),
        )
        .await?;

        let virtual_ids = self.virtual_container_ids().await?;
        let mail_store = &self.engine.storage().mail;
        let msgs_page = mail_store
            .list_messages(&MessageListFilter {
                account_ids: vec![self.account.id],
                thread_id: Some(thread_id),
                include_virtual: true,
                limit: 500,
                ..MessageListFilter::default()
            })
            .await?;

        let mut visible: Vec<Message> = msgs_page
            .items
            .into_iter()
            .filter(|m| {
                self.principal
                    .scope
                    .is_message_visible(&m.container_ids, &virtual_ids)
            })
            .collect();

        if visible.is_empty() {
            return Err(CorvusError::NotFound {
                resource: "thread",
                id: thread_id.to_string(),
            });
        }

        visible.sort_by(|a, b| {
            a.sent_at
                .unwrap_or(a.received_at)
                .cmp(&b.sent_at.unwrap_or(b.received_at))
                .then_with(|| a.id.cmp(&b.id))
        });

        let mut participants = Vec::new();
        let mut seen_addrs = HashSet::new();
        let mut turns = Vec::with_capacity(visible.len());
        let mut all_attachments = Vec::new();
        let mut latest_verification_code: Option<VerificationCode> = None;
        let mut unread_count = 0usize;

        for msg in &visible {
            for addr in msg.from.iter().chain(&msg.to).chain(&msg.cc) {
                let key = addr.address.trim().to_ascii_lowercase();
                if !key.is_empty() && seen_addrs.insert(key) {
                    participants.push(addr.clone());
                }
            }
            if !msg.keywords.contains(&Keyword::Seen) {
                unread_count += 1;
            }
            if let Some(code) = &msg.signals.verification_code {
                latest_verification_code = Some(code.clone());
            }

            let body = mail_store.get_message_body(msg.id).await?;
            let latest_markdown = body
                .map(|b| b.latest_markdown)
                .or_else(|| msg.snippet.clone())
                .unwrap_or_default();

            let msg_attachments = mail_store.list_attachments_for_message(msg.id).await?;
            all_attachments.extend(msg_attachments.iter().cloned());

            turns.push(ThreadContextTurn {
                message_id: msg.id,
                from: msg.from.clone(),
                to: msg.to.clone(),
                cc: msg.cc.clone(),
                sent_at: msg.sent_at,
                received_at: msg.received_at,
                keywords: msg.keywords.clone(),
                latest_markdown,
                signals: msg.signals.clone(),
                attachments: msg_attachments,
            });
        }

        let subject = visible.first().and_then(|m| m.subject.clone());
        let message_count = turns.len();

        Ok(ThreadContext {
            thread_id,
            account_id: self.account.id,
            subject,
            participants,
            turns,
            attachments: all_attachments,
            latest_verification_code,
            message_count,
            unread_count,
        })
    }
}
