//! Account-scoped mail operations (`ScopedMail`): container/label CRUD, strict
//! container-intersection visibility filtering, deduplicated `ThreadContext`,
//! reversible 7-day triage, draft CAS ownership handoff, outbound send/reply/
//! preflight/scheduling, and 3-stage cross-account transfers.

pub mod attachments;
pub mod bulk;
pub mod compose;
pub mod compose_settings;
pub mod containers;
pub mod dispatch;
pub mod drafts;
pub mod prefill;
pub mod scheduled;
pub mod transfers;
pub mod triage;
pub mod undo;
pub mod unified;

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use core_model::{
    AccountId, AttachmentMeta, AuditId, ConnectedAccount, ContainerId, CorvusError,
    EffectivePermissions, EmailAddress, Keyword, Message, MessageId, MessageSignals, Page,
    PermissionSet, Principal, Thread, ThreadId, VerificationCode,
};
use serde::{Deserialize, Serialize};
use storage_core::{AuditUndoOp, MessageListFilter, ThreadListFilter};

use crate::audit::{AuditRecord, append_audit, emit_outbox_event, require_capability};
use crate::drivers::{DriverCtx, MailDriver};
use crate::sync_status::{SyncStatus, load_sync_status};
use crate::threading::ThreadResolver;
use crate::workspace::CorvusEngine;

pub use attachments::{
    AttachmentFile, MAX_DRAFT_ATTACHMENT_BYTES, MessageContent, NewAttachment, ThreadMessage,
};
pub use bulk::{BulkTriageReceipt, MAX_BULK_MESSAGES, TriageAction, TriageFailure};
pub use compose::{
    AutomaticCopies, PreflightInput, ReplyMailRequest, SendMailOutcome, SendMailRequest,
    SendOptions,
};
pub use compose_settings::{SenderIdentityInput, SignatureInput, TemplateInput};
pub use dispatch::{ScheduledSendReport, process_due_scheduled_sends};
pub use drafts::{DraftInput, DraftPatch};
pub use prefill::DraftKind;
pub use scheduled::ScheduledSend;
pub use transfers::TransferRequest;
pub use triage::{MarkAllReadReceipt, MarkAllReadScope, TriageReceipt};
pub use unified::ThreadQuery;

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

    pub(crate) async fn record_allowed_audit(
        &self,
        operation: &str,
        resource_kind: &str,
        resource_id: Option<&str>,
        required_capability: Option<&str>,
        undo_op: Option<AuditUndoOp>,
    ) -> Result<AuditId, CorvusError> {
        append_audit(
            self.engine.storage(),
            AuditRecord {
                principal: &self.principal,
                account_id: Some(self.account.id),
                operation,
                resource_kind,
                resource_id,
                allowed: true,
                violated_layer: None,
                required_capability,
                undo_op: undo_op.as_ref(),
                occurred_at: Utc::now(),
            },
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

    /// Drops the containers the caller may not see. Returns `false` if that leaves a filter that
    /// can match nothing.
    fn narrow_to_visible_containers(
        &self,
        container_ids: &mut Vec<ContainerId>,
        virtual_ids: &BTreeSet<ContainerId>,
    ) -> bool {
        if container_ids.is_empty() {
            return true;
        }
        let scope = &self.principal.scope;
        container_ids.retain(|cid| {
            !scope.denied_containers.contains(cid)
                && (virtual_ids.contains(cid) || scope.is_container_visible(*cid))
        });
        !container_ids.is_empty()
    }

    async fn load_visible_thread_messages(
        &self,
        thread_id: ThreadId,
        virtual_ids: &BTreeSet<ContainerId>,
    ) -> Result<Vec<Message>, CorvusError> {
        let page = self
            .engine
            .storage()
            .mail
            .list_messages(&MessageListFilter {
                account_ids: vec![self.account.id],
                thread_id: Some(thread_id),
                include_virtual: true,
                limit: 500,
                ..MessageListFilter::default()
            })
            .await?;
        Ok(page
            .items
            .into_iter()
            .filter(|m| {
                self.principal
                    .scope
                    .is_message_visible(&m.container_ids, virtual_ids)
            })
            .collect())
    }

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

        let virtual_ids = self.virtual_container_ids().await?;
        if !self.narrow_to_visible_containers(&mut filter.container_ids, &virtual_ids) {
            return Ok(Page::empty());
        }

        filter.account_ids = vec![self.account.id];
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
        let total = page.next_cursor.is_none().then_some(visible.len() as u64);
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

        let virtual_ids = self.virtual_container_ids().await?;
        if !self.narrow_to_visible_containers(&mut filter.container_ids, &virtual_ids) {
            return Ok(Page::empty());
        }

        filter.account_ids = vec![self.account.id];
        let page = self.engine.storage().mail.list_threads(&filter).await?;

        let mut visible_threads = Vec::with_capacity(page.items.len());
        for thread in page.items {
            if let Some(thread) = self.visible_thread_summary(thread.id, &virtual_ids).await?
                && (!filter.unread_only || thread.unread_count > 0)
            {
                visible_threads.push(thread);
            }
        }

        let total = page
            .next_cursor
            .is_none()
            .then_some(visible_threads.len() as u64);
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
        let _ = mail_store
            .get_thread(thread_id)
            .await?
            .filter(|t| t.account_id == self.account.id)
            .ok_or_else(|| CorvusError::NotFound {
                resource: "thread",
                id: thread_id.to_string(),
            })?;

        let virtual_ids = self.virtual_container_ids().await?;
        self.visible_thread_summary(thread_id, &virtual_ids)
            .await?
            .ok_or_else(|| CorvusError::NotFound {
                resource: "thread",
                id: thread_id.to_string(),
            })
    }

    /// Summarizes a thread from the messages the caller may see, or `None` if there are none.
    pub(crate) async fn visible_thread_summary(
        &self,
        thread_id: ThreadId,
        virtual_ids: &BTreeSet<ContainerId>,
    ) -> Result<Option<Thread>, CorvusError> {
        let messages = self
            .load_visible_thread_messages(thread_id, virtual_ids)
            .await?;
        Ok(ThreadResolver::build_thread_summary(
            thread_id,
            self.account.id,
            &messages,
            &[],
        ))
    }

    /// Returns every message of a thread, oldest first, or an error if the caller sees none.
    pub(crate) async fn thread_messages(
        &self,
        thread_id: ThreadId,
    ) -> Result<Vec<Message>, CorvusError> {
        let virtual_ids = self.virtual_container_ids().await?;
        let mut messages = self
            .load_visible_thread_messages(thread_id, &virtual_ids)
            .await?;
        if messages.is_empty() {
            return Err(CorvusError::NotFound {
                resource: "thread",
                id: thread_id.to_string(),
            });
        }
        messages.sort_by_key(|m| (m.sent_at.unwrap_or(m.received_at), m.id));
        Ok(messages)
    }

    /// What mail sync is doing for this account, and how many messages are stored.
    pub async fn sync_status(&self) -> Result<(SyncStatus, u64), CorvusError> {
        self.require(
            PermissionSet::MAIL_READ,
            "mail.sync.status",
            "account",
            None,
        )
        .await?;
        let storage = self.engine.storage();
        let status = load_sync_status(storage, self.account.id).await?;
        let stored_messages = storage.mail.count_messages(self.account.id).await?;
        Ok((status, stored_messages))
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

        let visible = self.thread_messages(thread_id).await?;
        let mail_store = &self.engine.storage().mail;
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
