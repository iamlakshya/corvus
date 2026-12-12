//! Agent mail sending, recipient resolution, inbox polling, thread access,
//! and atomic CAS delivery state transitions (`Queued -> Delivered -> Read -> Acked | Nacked`).

use std::collections::HashMap;

use chrono::Utc;
use core_model::{
    AgentDelivery, AgentDeliveryId, AgentDeliveryState, AgentInboxItem, AgentMailboxId,
    AgentMailboxStatus, AgentMessage, AgentMessageId, AgentMessageKind, AgentThreadId, CorvusError,
    PermissionSet, PolicyLayerKind, SenderContextSnapshot,
};
use serde_json::json;
use storage_core::{AgentInboxFilter, DEFAULT_PAGE_LIMIT, StorageError};

use crate::audit::emit_outbox_event;

use super::{
    AgentThreadDetail, MAX_MESSAGE_PARTS, MAX_METADATA_BYTES, MAX_RECIPIENT_SELECTORS,
    MAX_SUBJECT_CHARS, ScopedAgentMail, SendAgentMessageInput, SendAgentMessageResult,
    delivery_event_payload, delivery_expired_error, mailbox_archived_error, trim_non_empty,
};

impl ScopedAgentMail<'_> {
    /// Sends an agent message with atomic recipient resolution, isolated blob ownership checks,
    /// thread/task participation guards, fan-out/size caps, idempotent replay, and outbox emission.
    pub async fn send_message(
        &self,
        mut input: SendAgentMessageInput,
    ) -> Result<SendAgentMessageResult, CorvusError> {
        let sender_str = input.sender_mailbox_id.to_string();
        self.require_workspace_cap(
            PermissionSet::AGENT_MAIL_SEND,
            "agent_mail.message.send",
            "agent_mailbox",
            Some(&sender_str),
        )
        .await?;

        let sender = self
            .load_owned_mailbox(input.sender_mailbox_id, "agent_mail.message.send")
            .await?;
        if sender.status == AgentMailboxStatus::Archived {
            return Err(mailbox_archived_error(&sender));
        }

        // P0-3: Reserve AgentMessageKind::System and metadata.a2a_action for engine-managed ops.
        if input.kind == AgentMessageKind::System || input.metadata.get("a2a_action").is_some() {
            return Err(CorvusError::Validation {
                code: "agent_message.reserved_system_kind".to_owned(),
                detail:
                    "AgentMessageKind::System and metadata.a2a_action are reserved for engine-managed operations"
                        .to_owned(),
            });
        }

        // P0-10: Enforce message part, selector, subject, and metadata caps before DB queries.
        if input.parts.is_empty() {
            return Err(CorvusError::Validation {
                code: "agent_message.empty_parts".to_owned(),
                detail: "agent message must contain at least one content part".to_owned(),
            });
        }
        if input.parts.len() > MAX_MESSAGE_PARTS {
            return Err(CorvusError::Validation {
                code: "agent_message.too_many_parts".to_owned(),
                detail: format!(
                    "agent message has {} parts, exceeding maximum of {MAX_MESSAGE_PARTS}",
                    input.parts.len()
                ),
            });
        }
        if input.to.len().saturating_add(input.cc.len()) > MAX_RECIPIENT_SELECTORS {
            return Err(CorvusError::Validation {
                code: "agent_message.too_many_selectors".to_owned(),
                detail: format!(
                    "combined to+cc recipient selectors exceed maximum of {MAX_RECIPIENT_SELECTORS}"
                ),
            });
        }
        if let Some(ref subject) = input.subject
            && subject.chars().count() > MAX_SUBJECT_CHARS
        {
            return Err(CorvusError::Validation {
                code: "agent_message.subject_too_long".to_owned(),
                detail: format!("subject exceeds maximum length of {MAX_SUBJECT_CHARS} characters"),
            });
        }

        let metadata = if input.metadata.is_null() {
            json!({})
        } else {
            input.metadata
        };
        let metadata_bytes = serde_json::to_vec(&metadata)
            .map_err(|err| CorvusError::Validation {
                code: "agent_message.invalid_metadata".to_owned(),
                detail: format!("failed to serialize message metadata: {err}"),
            })?
            .len();
        if metadata_bytes > MAX_METADATA_BYTES {
            return Err(CorvusError::Validation {
                code: "agent_message.metadata_too_large".to_owned(),
                detail: format!(
                    "serialized metadata size {metadata_bytes} exceeds maximum of {MAX_METADATA_BYTES} bytes"
                ),
            });
        }

        let idempotency_key = trim_non_empty(input.idempotency_key);
        if let Some(ref key) = idempotency_key
            && let Some(replay) = self.replay_idempotent_message(sender.id, key).await?
        {
            return Ok(replay);
        }

        // P1-4: Reject already-expired messages.
        let now = Utc::now();
        if let Some(exp) = input.expires_at
            && exp <= now
        {
            return Err(CorvusError::Validation {
                code: "agent_message.expired_in_past".to_owned(),
                detail: "expires_at must be strictly in the future".to_owned(),
            });
        }

        // P0-1: Verify every BlobRef belongs to an isolated agent-plane blob owned by caller
        // (or any agent-plane blob for AGENT_MAIL_ADMIN) and stamp authoritative size_bytes.
        self.validate_and_stamp_blob_refs(&mut input.parts).await?;

        // P0-2: Verify thread participation whenever targeting an existing thread or reply parent.
        let thread_id = self
            .resolve_thread_id(input.thread_id, input.in_reply_to)
            .await?;

        // P0-3: Verify task participation whenever appending to an existing task_id.
        if let Some(task_id) = input.task_id {
            self.ensure_task_participant_if_exists(task_id, "agent_mail.message.send")
                .await?;
        }

        let (to_mailbox_ids, cc_mailbox_ids, resolved_channel_id, recipient_ids) = self
            .resolve_all_recipients(
                sender.id,
                &input.to,
                &input.cc,
                input.channel_id,
                input.channel_slug.as_deref(),
            )
            .await?;

        let message_id = AgentMessageId::new_v7();
        let message = AgentMessage {
            id: message_id,
            thread_id,
            sender_mailbox_id: sender.id,
            sender_handle: sender.handle.clone(),
            sender_context: SenderContextSnapshot::from_mailbox(&sender),
            channel_id: resolved_channel_id,
            to_mailbox_ids,
            cc_mailbox_ids,
            kind: input.kind,
            priority: input.priority,
            subject: input.subject,
            parts: input.parts,
            in_reply_to: input.in_reply_to,
            task_id: input.task_id,
            correlation_id: input.correlation_id,
            idempotency_key: idempotency_key.clone(),
            requires_ack: input.requires_ack,
            ack_deadline_at: input.ack_deadline_at,
            expires_at: input.expires_at,
            metadata,
            created_at: now,
        };

        let deliveries: Vec<AgentDelivery> = recipient_ids
            .iter()
            .map(|&recipient_mailbox_id| AgentDelivery {
                id: AgentDeliveryId::new_v7(),
                message_id,
                thread_id,
                recipient_mailbox_id,
                state: AgentDeliveryState::Queued,
                delivered_at: None,
                read_at: None,
                acked_at: None,
                nack_reason: None,
                expires_at: input.expires_at,
                created_at: now,
                updated_at: now,
            })
            .collect();

        // P1-5: Handle concurrent idempotency TOCTOU races by re-fetching on StorageError::Conflict.
        match self
            .store()
            .insert_message_with_deliveries(&message, &deliveries)
            .await
        {
            Ok(()) => {}
            Err(StorageError::Conflict { .. }) if idempotency_key.is_some() => {
                if let Some(ref key) = idempotency_key
                    && let Some(replay) = self.replay_idempotent_message(sender.id, key).await?
                {
                    return Ok(replay);
                }
                return Err(CorvusError::Conflict {
                    code: "storage.conflict".to_owned(),
                    detail: "concurrent message insert conflict".to_owned(),
                });
            }
            Err(err) => return Err(CorvusError::from(err)),
        }

        let msg_id_str = message.id.to_string();
        self.emit_audit_and_event(
            "agent_mail.message.sent",
            "agent_message",
            &msg_id_str,
            Some("agent_mail:send"),
            json!({
                "message_id": message.id,
                "sender_mailbox_id": message.sender_mailbox_id,
                "recipient_mailbox_ids": recipient_ids,
                "channel_id": message.channel_id,
                "thread_id": message.thread_id,
                "priority": message.priority,
                "kind": message.kind,
                "requires_ack": message.requires_ack,
            }),
            now,
        )
        .await?;

        Ok(SendAgentMessageResult {
            message,
            deliveries,
            idempotent_replay: false,
        })
    }

    /// Polls an owned mailbox's inbox and transitions `Queued` items to `Delivered`.
    pub async fn poll_inbox(
        &self,
        mailbox_id: AgentMailboxId,
        filter: AgentInboxFilter,
    ) -> Result<Vec<AgentInboxItem>, CorvusError> {
        self.poll_inbox_with_options(mailbox_id, filter, true).await
    }

    /// Polls an owned mailbox's inbox, optionally transitioning `Queued -> Delivered` via CAS.
    pub async fn poll_inbox_with_options(
        &self,
        mailbox_id: AgentMailboxId,
        mut filter: AgentInboxFilter,
        mark_delivered: bool,
    ) -> Result<Vec<AgentInboxItem>, CorvusError> {
        let id_str = mailbox_id.to_string();
        self.require_workspace_cap(
            PermissionSet::AGENT_MAIL_READ,
            "agent_mail.inbox.poll",
            "agent_mailbox",
            Some(&id_str),
        )
        .await?;
        let _ = self
            .load_owned_mailbox(mailbox_id, "agent_mail.inbox.poll")
            .await?;

        let now = Utc::now();
        filter.recipient_mailbox_id = mailbox_id;
        filter.now.get_or_insert(now);
        let mut items = self.store().list_inbox(&filter).await?;
        if mark_delivered {
            for item in &mut items {
                if item.delivery.state == AgentDeliveryState::Queued
                    && !item.delivery.expires_at.is_some_and(|exp| exp <= now)
                {
                    let mut candidate = item.delivery.clone();
                    candidate.state = AgentDeliveryState::Delivered;
                    candidate.delivered_at = Some(now);
                    candidate.updated_at = now;
                    let transitioned = self
                        .store()
                        .transition_delivery_state(&candidate, &[AgentDeliveryState::Queued])
                        .await?;
                    if transitioned {
                        item.delivery = candidate;
                    } else if let Some(current) =
                        self.store().get_delivery(item.delivery.id).await?
                    {
                        item.delivery = current;
                    }
                }
            }
        }
        Ok(items)
    }

    /// Reads an agent thread after verifying caller owns a participating mailbox (or holds `agent_mail:admin`).
    ///
    /// For non-admin callers, returned `deliveries` are filtered to deliveries where the caller
    /// owns either the delivery's recipient mailbox or the parent message's sender mailbox.
    pub async fn read_thread(
        &self,
        thread_id: AgentThreadId,
        mailbox_id: Option<AgentMailboxId>,
        limit: u32,
    ) -> Result<AgentThreadDetail, CorvusError> {
        let tid_str = thread_id.to_string();
        self.require_workspace_cap(
            PermissionSet::AGENT_MAIL_READ,
            "agent_mail.thread.read",
            "agent_thread",
            Some(&tid_str),
        )
        .await?;

        if let Some(mid) = mailbox_id {
            let _ = self
                .load_owned_mailbox(mid, "agent_mail.thread.read")
                .await?;
        }

        let effective_limit = if limit == 0 {
            DEFAULT_PAGE_LIMIT
        } else {
            limit
        };
        let messages = self
            .store()
            .list_thread_messages(thread_id, effective_limit)
            .await?;
        if messages.is_empty() {
            return Err(CorvusError::NotFound {
                resource: "agent_thread",
                id: tid_str,
            });
        }

        let (participants, mut deliveries) =
            self.collect_participants_and_deliveries(&messages).await?;

        let is_admin = self.has_workspace_cap(PermissionSet::AGENT_MAIL_ADMIN);
        if !is_admin {
            let authorized = match mailbox_id {
                Some(mid) => participants.contains(&mid),
                None => self.caller_owns_any_mailbox(&participants).await?,
            };
            if !authorized {
                self.record_denied(
                    "agent_mail.thread.read",
                    "agent_thread",
                    Some(&tid_str),
                    PolicyLayerKind::Principal,
                    Some("agent_mail:admin"),
                )
                .await?;
                return Err(thread_not_participant_error(Some(thread_id)));
            }

            // P0-2: Filter deliveries so non-admin callers only see deliveries for messages
            // they sent or deliveries addressed to their own mailboxes.
            let sender_by_msg: HashMap<AgentMessageId, AgentMailboxId> = messages
                .iter()
                .map(|m| (m.id, m.sender_mailbox_id))
                .collect();
            let principal_id = self.workspace.principal().id;
            let mut owned_cache: HashMap<AgentMailboxId, bool> = HashMap::new();
            let mut filtered = Vec::with_capacity(deliveries.len());
            for delivery in deliveries {
                let recipient_owned = self
                    .is_mailbox_owned_cached(
                        delivery.recipient_mailbox_id,
                        principal_id,
                        &mut owned_cache,
                    )
                    .await?;
                let sender_owned = match sender_by_msg.get(&delivery.message_id).copied() {
                    Some(sid) => {
                        self.is_mailbox_owned_cached(sid, principal_id, &mut owned_cache)
                            .await?
                    }
                    None => false,
                };
                if recipient_owned || sender_owned {
                    filtered.push(delivery);
                }
            }
            deliveries = filtered;
        }

        Ok(AgentThreadDetail {
            thread_id,
            messages,
            deliveries,
        })
    }

    /// Marks an owned delivery as `Read` using atomic CAS and emits `agent_mail.delivery.read`.
    pub async fn mark_read(
        &self,
        delivery_id: AgentDeliveryId,
    ) -> Result<AgentDelivery, CorvusError> {
        let mut delivery = self
            .load_owned_delivery(delivery_id, "agent_mail.delivery.read")
            .await?;
        let now = Utc::now();
        match delivery.state {
            AgentDeliveryState::Expired => return Err(delivery_expired_error(delivery_id)),
            AgentDeliveryState::Read | AgentDeliveryState::Acked | AgentDeliveryState::Nacked => {
                return Ok(delivery);
            }
            AgentDeliveryState::Queued | AgentDeliveryState::Delivered => {
                if delivery.expires_at.is_some_and(|exp| exp <= now) {
                    return Err(delivery_expired_error(delivery_id));
                }
            }
        }
        delivery.state = AgentDeliveryState::Read;
        delivery.delivered_at.get_or_insert(now);
        delivery.read_at = Some(now);
        delivery.updated_at = now;

        let transitioned = self
            .store()
            .transition_delivery_state(
                &delivery,
                &[AgentDeliveryState::Queued, AgentDeliveryState::Delivered],
            )
            .await?;
        if !transitioned {
            let current = self.reload_delivery(delivery_id).await?;
            return match current.state {
                AgentDeliveryState::Expired => Err(delivery_expired_error(delivery_id)),
                AgentDeliveryState::Read
                | AgentDeliveryState::Acked
                | AgentDeliveryState::Nacked => Ok(current),
                AgentDeliveryState::Queued | AgentDeliveryState::Delivered => {
                    Err(concurrent_delivery_transition_error(delivery_id))
                }
            };
        }

        emit_outbox_event(
            self.workspace.storage(),
            None,
            "agent_mail.delivery.read",
            "agent_delivery",
            &delivery_id.to_string(),
            delivery_event_payload(&delivery),
            now,
        )
        .await?;
        Ok(delivery)
    }

    /// Acknowledges an owned delivery (`Acked`) via atomic CAS and emits `agent_mail.delivery.acked`.
    pub async fn ack_delivery(
        &self,
        delivery_id: AgentDeliveryId,
    ) -> Result<AgentDelivery, CorvusError> {
        let mut delivery = self
            .load_owned_delivery(delivery_id, "agent_mail.delivery.ack")
            .await?;
        let now = Utc::now();
        match delivery.state {
            AgentDeliveryState::Expired => return Err(delivery_expired_error(delivery_id)),
            AgentDeliveryState::Nacked => return Err(already_nacked_error(delivery_id)),
            AgentDeliveryState::Acked => return Ok(delivery),
            AgentDeliveryState::Queued
            | AgentDeliveryState::Delivered
            | AgentDeliveryState::Read => {
                if delivery.expires_at.is_some_and(|exp| exp <= now) {
                    return Err(delivery_expired_error(delivery_id));
                }
            }
        }
        delivery.state = AgentDeliveryState::Acked;
        delivery.delivered_at.get_or_insert(now);
        delivery.read_at.get_or_insert(now);
        delivery.acked_at = Some(now);
        delivery.updated_at = now;

        let transitioned = self
            .store()
            .transition_delivery_state(
                &delivery,
                &[
                    AgentDeliveryState::Queued,
                    AgentDeliveryState::Delivered,
                    AgentDeliveryState::Read,
                ],
            )
            .await?;
        if !transitioned {
            let current = self.reload_delivery(delivery_id).await?;
            return match current.state {
                AgentDeliveryState::Expired => Err(delivery_expired_error(delivery_id)),
                AgentDeliveryState::Nacked => Err(already_nacked_error(delivery_id)),
                AgentDeliveryState::Acked => Ok(current),
                AgentDeliveryState::Queued
                | AgentDeliveryState::Delivered
                | AgentDeliveryState::Read => {
                    Err(concurrent_delivery_transition_error(delivery_id))
                }
            };
        }

        self.emit_audit_and_event(
            "agent_mail.delivery.acked",
            "agent_delivery",
            &delivery_id.to_string(),
            Some("agent_mail:read"),
            delivery_event_payload(&delivery),
            now,
        )
        .await?;
        Ok(delivery)
    }

    /// Negatively acknowledges an owned delivery (`Nacked`) via atomic CAS and emits `agent_mail.delivery.nacked`.
    pub async fn nack_delivery(
        &self,
        delivery_id: AgentDeliveryId,
        reason: Option<String>,
    ) -> Result<AgentDelivery, CorvusError> {
        let mut delivery = self
            .load_owned_delivery(delivery_id, "agent_mail.delivery.nack")
            .await?;
        let now = Utc::now();
        match delivery.state {
            AgentDeliveryState::Expired => return Err(delivery_expired_error(delivery_id)),
            AgentDeliveryState::Acked => return Err(already_acked_error(delivery_id)),
            AgentDeliveryState::Nacked => return Ok(delivery),
            AgentDeliveryState::Queued
            | AgentDeliveryState::Delivered
            | AgentDeliveryState::Read => {
                if delivery.expires_at.is_some_and(|exp| exp <= now) {
                    return Err(delivery_expired_error(delivery_id));
                }
            }
        }
        delivery.state = AgentDeliveryState::Nacked;
        delivery.delivered_at.get_or_insert(now);
        delivery.read_at.get_or_insert(now);
        delivery.nack_reason = trim_non_empty(reason);
        delivery.updated_at = now;

        let transitioned = self
            .store()
            .transition_delivery_state(
                &delivery,
                &[
                    AgentDeliveryState::Queued,
                    AgentDeliveryState::Delivered,
                    AgentDeliveryState::Read,
                ],
            )
            .await?;
        if !transitioned {
            let current = self.reload_delivery(delivery_id).await?;
            return match current.state {
                AgentDeliveryState::Expired => Err(delivery_expired_error(delivery_id)),
                AgentDeliveryState::Acked => Err(already_acked_error(delivery_id)),
                AgentDeliveryState::Nacked => Ok(current),
                AgentDeliveryState::Queued
                | AgentDeliveryState::Delivered
                | AgentDeliveryState::Read => {
                    Err(concurrent_delivery_transition_error(delivery_id))
                }
            };
        }

        self.emit_audit_and_event(
            "agent_mail.delivery.nacked",
            "agent_delivery",
            &delivery_id.to_string(),
            Some("agent_mail:read"),
            delivery_event_payload(&delivery),
            now,
        )
        .await?;
        Ok(delivery)
    }

    // -------------------------------------------------------------------------
    // Internal resolution helpers
    // -------------------------------------------------------------------------

    async fn replay_idempotent_message(
        &self,
        sender_id: AgentMailboxId,
        key: &str,
    ) -> Result<Option<SendAgentMessageResult>, CorvusError> {
        let Some(existing) = self
            .store()
            .find_message_by_idempotency(sender_id, key)
            .await?
        else {
            return Ok(None);
        };
        let deliveries = self
            .store()
            .list_deliveries_for_message(existing.id)
            .await?;
        Ok(Some(SendAgentMessageResult {
            message: existing,
            deliveries,
            idempotent_replay: true,
        }))
    }

    async fn reload_delivery(
        &self,
        delivery_id: AgentDeliveryId,
    ) -> Result<AgentDelivery, CorvusError> {
        self.store()
            .get_delivery(delivery_id)
            .await?
            .ok_or_else(|| CorvusError::NotFound {
                resource: "agent_delivery",
                id: delivery_id.to_string(),
            })
    }

    async fn is_mailbox_owned_cached(
        &self,
        mailbox_id: AgentMailboxId,
        principal_id: core_model::PrincipalId,
        cache: &mut HashMap<AgentMailboxId, bool>,
    ) -> Result<bool, CorvusError> {
        if let Some(&owned) = cache.get(&mailbox_id) {
            return Ok(owned);
        }
        let owned = self
            .store()
            .get_mailbox(mailbox_id)
            .await?
            .is_some_and(|m| m.owner_principal_id == principal_id);
        cache.insert(mailbox_id, owned);
        Ok(owned)
    }

    async fn resolve_thread_id(
        &self,
        explicit: Option<AgentThreadId>,
        in_reply_to: Option<AgentMessageId>,
    ) -> Result<AgentThreadId, CorvusError> {
        if let Some(parent_id) = in_reply_to {
            let parent = self.store().get_message(parent_id).await?.ok_or_else(|| {
                CorvusError::NotFound {
                    resource: "agent_message",
                    id: parent_id.to_string(),
                }
            })?;
            self.ensure_thread_participant(parent.thread_id, Some(&parent))
                .await?;
            if let Some(tid) = explicit
                && tid != parent.thread_id
            {
                return Err(CorvusError::Validation {
                    code: "agent_message.thread_mismatch".to_owned(),
                    detail: format!(
                        "explicit thread_id '{tid}' does not match parent message thread '{}'",
                        parent.thread_id
                    ),
                });
            }
            return Ok(parent.thread_id);
        }
        if let Some(tid) = explicit {
            self.ensure_thread_participant(tid, None).await?;
            return Ok(tid);
        }
        Ok(AgentThreadId::new_v7())
    }

    async fn ensure_thread_participant(
        &self,
        thread_id: AgentThreadId,
        known_parent: Option<&AgentMessage>,
    ) -> Result<(), CorvusError> {
        if self.has_workspace_cap(PermissionSet::AGENT_MAIL_ADMIN) {
            return Ok(());
        }
        let mut existing = self.store().list_thread_messages(thread_id, 200).await?;
        if existing.is_empty()
            && let Some(parent) = known_parent
        {
            existing.push(parent.clone());
        }
        if existing.is_empty() {
            return Ok(());
        }
        let (participants, _) = self.collect_participants_and_deliveries(&existing).await?;
        if !self.caller_owns_any_mailbox(&participants).await? {
            if let Some(parent) = known_parent {
                let pid_str = parent.id.to_string();
                self.record_denied(
                    "agent_mail.message.send",
                    "agent_message",
                    Some(&pid_str),
                    PolicyLayerKind::Principal,
                    Some("agent_mail:admin"),
                )
                .await?;
                return Err(thread_not_participant_error(None));
            }
            let tid_str = thread_id.to_string();
            self.record_denied(
                "agent_mail.message.send",
                "agent_thread",
                Some(&tid_str),
                PolicyLayerKind::Principal,
                Some("agent_mail:admin"),
            )
            .await?;
            return Err(thread_not_participant_error(Some(thread_id)));
        }
        Ok(())
    }
}

fn thread_not_participant_error(thread_id: Option<AgentThreadId>) -> CorvusError {
    let detail = match thread_id {
        Some(tid) => format!("caller does not own a participating mailbox in thread '{tid}'"),
        None => "caller does not own a participating mailbox in the referenced message's thread"
            .to_owned(),
    };
    CorvusError::PolicyDenied {
        layer: PolicyLayerKind::Principal,
        code: "policy.agent_thread_not_participant".to_owned(),
        required_capability: Some("agent_mail:admin".to_owned()),
        detail,
        remediation: Some(
            "Operate only on threads involving your own mailboxes or grant agent_mail:admin."
                .to_owned(),
        ),
    }
}

fn already_nacked_error(delivery_id: AgentDeliveryId) -> CorvusError {
    CorvusError::Conflict {
        code: "agent_delivery.already_nacked".to_owned(),
        detail: format!("delivery '{delivery_id}' was already nacked"),
    }
}

fn already_acked_error(delivery_id: AgentDeliveryId) -> CorvusError {
    CorvusError::Conflict {
        code: "agent_delivery.already_acked".to_owned(),
        detail: format!("delivery '{delivery_id}' was already acknowledged"),
    }
}

fn concurrent_delivery_transition_error(delivery_id: AgentDeliveryId) -> CorvusError {
    CorvusError::Conflict {
        code: "agent_delivery.concurrent_transition".to_owned(),
        detail: format!("delivery '{delivery_id}' transitioned concurrently"),
    }
}
