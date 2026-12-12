//! A2A task authorization, batch task listing, and engine-managed task cancellation.

use std::collections::{HashMap, HashSet};

use chrono::Utc;
use core_model::{
    AgentDelivery, AgentDeliveryId, AgentDeliveryState, AgentMailbox, AgentMailboxId,
    AgentMailboxStatus, AgentMessage, AgentMessageId, AgentMessageKind, AgentMessagePart,
    AgentMessagePriority, AgentTaskId, AgentThreadId, CorvusError, PermissionSet, PolicyLayerKind,
    SenderContextSnapshot,
};
use serde_json::{Map, Value, json};
use storage_core::{AgentInboxFilter, DEFAULT_PAGE_LIMIT};

use super::{CapRequirement, ScopedAgentMail, mailbox_archived_error, trim_non_empty};

const TASK_AUTH_PERMS: PermissionSet = PermissionSet::AGENT_MAIL_READ
    .union(PermissionSet::AGENT_MAIL_SEND)
    .union(PermissionSet::AGENT_MAIL_MANAGE);
const TASK_CANCEL_PERMS: PermissionSet =
    PermissionSet::AGENT_MAIL_SEND.union(PermissionSet::AGENT_MAIL_MANAGE);

/// Authorized A2A task snapshot containing chronological messages and their batch-loaded deliveries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedTask {
    pub messages: Vec<AgentMessage>,
    pub deliveries: Vec<AgentDelivery>,
}

/// Single authorized task returned by [`ScopedAgentMail::list_authorized_tasks`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedTaskEntry {
    pub task_id: AgentTaskId,
    pub task: AuthorizedTask,
}

impl ScopedAgentMail<'_> {
    /// Loads up to `limit` most recent chronological messages and their batch-loaded deliveries
    /// for `task_id`, verifies that `target_mailbox_id` participates in the task, and enforces
    /// that the caller owns at least one participating mailbox (or holds `agent_mail:admin`).
    pub async fn authorize_task(
        &self,
        task_id: AgentTaskId,
        target_mailbox_id: AgentMailboxId,
        limit: u32,
        operation: &str,
    ) -> Result<AuthorizedTask, CorvusError> {
        self.authorize_task_inner(task_id, target_mailbox_id, limit, operation, true)
            .await
    }

    /// Lists all tasks involving `target_mailbox_id` that the caller is authorized to view,
    /// using batch delivery lookups (`list_deliveries_for_messages`) and a single owned-mailbox query.
    pub async fn list_authorized_tasks(
        &self,
        target_mailbox_id: AgentMailboxId,
        thread_filter: Option<AgentThreadId>,
        scan_limit: u32,
        task_message_limit: u32,
    ) -> Result<Vec<AuthorizedTaskEntry>, CorvusError> {
        let target_str = target_mailbox_id.to_string();
        self.require_workspace_cap(
            PermissionSet::AGENT_MAIL_READ,
            "agent_mail.task.list",
            "agent_mailbox",
            Some(&target_str),
        )
        .await?;

        let is_admin = self.has_workspace_cap(PermissionSet::AGENT_MAIL_ADMIN);
        let owned_ids = self.load_owned_mailbox_ids().await?;
        if !is_admin && owned_ids.is_empty() {
            return Ok(Vec::new());
        }

        let effective_scan = if scan_limit == 0 {
            DEFAULT_PAGE_LIMIT
        } else {
            scan_limit
        };
        let effective_msg_limit = if task_message_limit == 0 {
            DEFAULT_PAGE_LIMIT
        } else {
            task_message_limit
        };

        let mut task_ids = Vec::new();
        let mut seen_tasks = HashSet::new();

        let mut target_filter = AgentInboxFilter::for_mailbox(target_mailbox_id);
        target_filter.include_expired = true;
        target_filter.thread_id = thread_filter;
        target_filter.limit = effective_scan;
        for item in self.store().list_inbox(&target_filter).await? {
            if let Some(tid) = item.message.task_id
                && seen_tasks.insert(tid)
            {
                task_ids.push(tid);
            }
        }

        // Include tasks initiated by `target_mailbox_id` to any of the caller's owned mailboxes.
        for &owned_id in &owned_ids {
            if owned_id == target_mailbox_id {
                continue;
            }
            let mut owned_filter = AgentInboxFilter::for_mailbox(owned_id);
            owned_filter.include_expired = true;
            owned_filter.thread_id = thread_filter;
            owned_filter.limit = effective_scan;
            for item in self.store().list_inbox(&owned_filter).await? {
                if let Some(tid) = item.message.task_id
                    && message_mentions_mailbox(&item.message, target_mailbox_id)
                    && seen_tasks.insert(tid)
                {
                    task_ids.push(tid);
                }
            }
        }

        if let Some(tid) = thread_filter {
            for msg in self
                .store()
                .list_thread_messages(tid, effective_scan)
                .await?
            {
                if let Some(task_id) = msg.task_id
                    && message_mentions_mailbox(&msg, target_mailbox_id)
                    && seen_tasks.insert(task_id)
                {
                    task_ids.push(task_id);
                }
            }
        }

        let mut out = Vec::new();
        for task_id in task_ids {
            let messages = self
                .store()
                .list_latest_task_messages(task_id, effective_msg_limit)
                .await?;
            if messages.is_empty() {
                continue;
            }
            let (participants, deliveries) = self
                .collect_task_participants_and_deliveries(task_id, &messages, effective_msg_limit)
                .await?;
            if !participants.contains(&target_mailbox_id) {
                continue;
            }
            if !is_admin && !participants.iter().any(|pid| owned_ids.contains(pid)) {
                continue;
            }
            out.push(AuthorizedTaskEntry {
                task_id,
                task: AuthorizedTask {
                    messages,
                    deliveries,
                },
            });
        }
        Ok(out)
    }

    /// Records an engine-managed `AgentMessageKind::System` A2A task cancellation message
    /// (`metadata.a2a_action = "cancel"`) with full participation authorization, non-archived
    /// sender/target guards, audit logging, and outbox event emission.
    pub async fn cancel_a2a_task(
        &self,
        task_id: AgentTaskId,
        target_mailbox_id: AgentMailboxId,
        sender_mailbox_id: Option<AgentMailboxId>,
        reason: Option<String>,
    ) -> Result<AgentMessage, CorvusError> {
        let tid_str = task_id.to_string();
        self.require_cap(
            CapRequirement::Any {
                mask: TASK_CANCEL_PERMS,
                primary: PermissionSet::AGENT_MAIL_SEND,
            },
            "agent_mail.task.cancel",
            "agent_task",
            Some(&tid_str),
        )
        .await?;

        let target = self.load_mailbox(target_mailbox_id).await?;
        if target.status == AgentMailboxStatus::Archived {
            return Err(mailbox_archived_error(&target));
        }

        // TASK_CANCEL_PERMS is a strict subset of TASK_AUTH_PERMS, so skip redundant cap check.
        let authorized = self
            .authorize_task_inner(
                task_id,
                target_mailbox_id,
                200,
                "agent_mail.task.cancel",
                false,
            )
            .await?;
        let [first_msg, ..] = authorized.messages.as_slice() else {
            return Err(CorvusError::NotFound {
                resource: "agent_task",
                id: tid_str,
            });
        };

        let sender = self
            .resolve_cancel_sender(&authorized.messages, &target, sender_mailbox_id)
            .await?;

        let now = Utc::now();
        let clean_reason = trim_non_empty(reason);
        let cancel_text = match clean_reason.as_deref() {
            Some(r) => format!("Task canceled via A2A: {r}"),
            None => "Task canceled via A2A.".to_owned(),
        };
        let mut meta = Map::new();
        meta.insert("a2a_action".to_owned(), json!("cancel"));
        if let Some(ref r) = clean_reason {
            meta.insert("reason".to_owned(), json!(r));
        }

        let msg_id = AgentMessageId::new_v7();
        let thread_id = first_msg.thread_id;
        let cancel_msg = AgentMessage {
            id: msg_id,
            thread_id,
            sender_mailbox_id: sender.id,
            sender_handle: sender.handle.clone(),
            sender_context: SenderContextSnapshot::from_mailbox(&sender),
            channel_id: None,
            to_mailbox_ids: vec![target.id],
            cc_mailbox_ids: Vec::new(),
            kind: AgentMessageKind::System,
            priority: AgentMessagePriority::High,
            subject: Some("A2A Task Canceled".to_owned()),
            parts: vec![AgentMessagePart::Text {
                text: cancel_text,
                media_type: Some("text/plain".to_owned()),
            }],
            in_reply_to: Some(first_msg.id),
            task_id: Some(task_id),
            correlation_id: None,
            idempotency_key: None,
            requires_ack: false,
            ack_deadline_at: None,
            expires_at: None,
            metadata: Value::Object(meta),
            created_at: now,
        };

        let delivery = AgentDelivery {
            id: AgentDeliveryId::new_v7(),
            message_id: msg_id,
            thread_id,
            recipient_mailbox_id: target.id,
            state: AgentDeliveryState::Queued,
            delivered_at: None,
            read_at: None,
            acked_at: None,
            nack_reason: None,
            expires_at: None,
            created_at: now,
            updated_at: now,
        };

        self.store()
            .insert_message_with_deliveries(&cancel_msg, &[delivery])
            .await?;
        let msg_id_str = cancel_msg.id.to_string();
        self.emit_audit_and_event(
            "agent_mail.message.sent",
            "agent_message",
            &msg_id_str,
            Some("agent_mail:send"),
            json!({
                "message_id": cancel_msg.id,
                "sender_mailbox_id": cancel_msg.sender_mailbox_id,
                "recipient_mailbox_ids": [target.id],
                "thread_id": cancel_msg.thread_id,
                "task_id": task_id,
                "kind": cancel_msg.kind,
                "priority": cancel_msg.priority,
                "a2a_action": "cancel",
            }),
            now,
        )
        .await?;

        Ok(cancel_msg)
    }

    pub(super) async fn ensure_task_participant_if_exists(
        &self,
        task_id: AgentTaskId,
        operation: &str,
    ) -> Result<(), CorvusError> {
        let existing = self.store().list_latest_task_messages(task_id, 200).await?;
        if existing.is_empty() || self.has_workspace_cap(PermissionSet::AGENT_MAIL_ADMIN) {
            return Ok(());
        }
        let (participants, _) = self
            .collect_task_participants_and_deliveries(task_id, &existing, 200)
            .await?;
        let owned_ids = self.load_owned_mailbox_ids().await?;
        if !participants.iter().any(|pid| owned_ids.contains(pid)) {
            let tid_str = task_id.to_string();
            self.record_denied(
                operation,
                "agent_task",
                Some(&tid_str),
                PolicyLayerKind::Principal,
                Some("agent_mail:admin"),
            )
            .await?;
            return Err(task_not_participant_error(task_id));
        }
        Ok(())
    }

    pub(super) async fn collect_participants_and_deliveries(
        &self,
        messages: &[AgentMessage],
    ) -> Result<(HashSet<AgentMailboxId>, Vec<AgentDelivery>), CorvusError> {
        let msg_ids: Vec<AgentMessageId> = messages.iter().map(|m| m.id).collect();
        let deliveries = self.store().list_deliveries_for_messages(&msg_ids).await?;
        let mut participants = HashSet::new();
        for msg in messages {
            participants.insert(msg.sender_mailbox_id);
            participants.extend(msg.to_mailbox_ids.iter().copied());
            participants.extend(msg.cc_mailbox_ids.iter().copied());
        }
        for d in &deliveries {
            participants.insert(d.recipient_mailbox_id);
        }
        Ok((participants, deliveries))
    }

    pub(super) async fn authorize_task_inner(
        &self,
        task_id: AgentTaskId,
        target_mailbox_id: AgentMailboxId,
        limit: u32,
        operation: &str,
        check_cap: bool,
    ) -> Result<AuthorizedTask, CorvusError> {
        let tid_str = task_id.to_string();
        if check_cap {
            self.require_cap(
                CapRequirement::Any {
                    mask: TASK_AUTH_PERMS,
                    primary: PermissionSet::AGENT_MAIL_READ,
                },
                operation,
                "agent_task",
                Some(&tid_str),
            )
            .await?;
        }

        let effective_limit = if limit == 0 {
            DEFAULT_PAGE_LIMIT
        } else {
            limit
        };
        let messages = self
            .store()
            .list_latest_task_messages(task_id, effective_limit)
            .await?;
        if messages.is_empty() {
            return Err(CorvusError::NotFound {
                resource: "agent_task",
                id: tid_str,
            });
        }

        let (participants, deliveries) = self
            .collect_task_participants_and_deliveries(task_id, &messages, effective_limit)
            .await?;
        if !participants.contains(&target_mailbox_id) {
            return Err(CorvusError::NotFound {
                resource: "agent_task",
                id: tid_str,
            });
        }

        if !self.has_workspace_cap(PermissionSet::AGENT_MAIL_ADMIN) {
            let owned_ids = self.load_owned_mailbox_ids().await?;
            if !participants.iter().any(|pid| owned_ids.contains(pid)) {
                self.record_denied(
                    operation,
                    "agent_task",
                    Some(&tid_str),
                    PolicyLayerKind::Principal,
                    Some("agent_mail:admin"),
                )
                .await?;
                return Err(task_not_participant_error(task_id));
            }
        }

        Ok(AuthorizedTask {
            messages,
            deliveries,
        })
    }

    async fn collect_task_participants_and_deliveries(
        &self,
        task_id: AgentTaskId,
        latest_messages: &[AgentMessage],
        limit: u32,
    ) -> Result<(HashSet<AgentMailboxId>, Vec<AgentDelivery>), CorvusError> {
        let (mut participants, deliveries) = self
            .collect_participants_and_deliveries(latest_messages)
            .await?;
        if latest_messages.len() as u32 == limit {
            let earliest = self.store().list_task_messages(task_id, 1).await?;
            let (early_participants, _) =
                self.collect_participants_and_deliveries(&earliest).await?;
            participants.extend(early_participants);
        }
        Ok((participants, deliveries))
    }

    async fn resolve_cancel_sender(
        &self,
        messages: &[AgentMessage],
        target: &AgentMailbox,
        explicit_sender: Option<AgentMailboxId>,
    ) -> Result<AgentMailbox, CorvusError> {
        if let Some(sid) = explicit_sender {
            let sender = self
                .load_owned_mailbox(sid, "agent_mail.task.cancel")
                .await?;
            return if sender.status == AgentMailboxStatus::Archived {
                Err(mailbox_archived_error(&sender))
            } else {
                Ok(sender)
            };
        }

        let principal_id = self.workspace.principal().id;
        let is_admin = self.has_workspace_cap(PermissionSet::AGENT_MAIL_ADMIN);

        let mut seen = HashSet::new();
        let ordered_candidates: Vec<AgentMailboxId> = messages
            .iter()
            .flat_map(|m| {
                std::iter::once(m.sender_mailbox_id)
                    .chain(m.to_mailbox_ids.iter().copied())
                    .chain(m.cc_mailbox_ids.iter().copied())
            })
            .chain(std::iter::once(target.id))
            .filter(|id| seen.insert(*id))
            .collect();

        let mut loaded: HashMap<AgentMailboxId, AgentMailbox> = HashMap::new();
        for &cid in &ordered_candidates {
            if let Some(mbx) = self.store().get_mailbox(cid).await? {
                loaded.insert(cid, mbx);
            }
        }

        let non_target_owned = || {
            ordered_candidates
                .iter()
                .filter(|&&cid| cid != target.id)
                .filter_map(|cid| loaded.get(cid))
                .filter(|m| m.owner_principal_id == principal_id)
        };

        if let Some(active) = non_target_owned().find(|m| m.status != AgentMailboxStatus::Archived)
        {
            return Ok(active.clone());
        }
        if target.owner_principal_id == principal_id {
            return Ok(target.clone());
        }
        if !is_admin && let Some(archived) = non_target_owned().next() {
            return Err(mailbox_archived_error(archived));
        }
        if is_admin {
            return Ok(ordered_candidates
                .iter()
                .filter_map(|cid| loaded.get(cid))
                .find(|m| m.status != AgentMailboxStatus::Archived)
                .cloned()
                .unwrap_or_else(|| target.clone()));
        }

        Err(CorvusError::PolicyDenied {
            layer: PolicyLayerKind::Principal,
            code: "policy.agent_mailbox_not_owned".to_owned(),
            required_capability: Some("agent_mail:admin".to_owned()),
            detail: format!(
                "caller '{principal_id}' owns no active or dormant sender mailbox for task cancellation"
            ),
            remediation: Some(
                "Pass an owned non-archived sender_mailbox_id or grant agent_mail:admin."
                    .to_owned(),
            ),
        })
    }
}

fn message_mentions_mailbox(msg: &AgentMessage, mailbox_id: AgentMailboxId) -> bool {
    msg.sender_mailbox_id == mailbox_id
        || msg.to_mailbox_ids.contains(&mailbox_id)
        || msg.cc_mailbox_ids.contains(&mailbox_id)
}

fn task_not_participant_error(task_id: AgentTaskId) -> CorvusError {
    CorvusError::PolicyDenied {
        layer: PolicyLayerKind::Principal,
        code: "policy.agent_task_not_participant".to_owned(),
        required_capability: Some("agent_mail:admin".to_owned()),
        detail: format!("caller does not own a participating mailbox in task '{task_id}'"),
        remediation: Some(
            "Operate only on tasks involving your own mailboxes or grant agent_mail:admin."
                .to_owned(),
        ),
    }
}
