//! Agent mail sending, recipient resolution, inbox polling, thread access,
//! and delivery state transitions (`Queued -> Delivered -> Read -> Acked | Nacked`).

use std::collections::HashSet;

use chrono::Utc;
use core_model::{
    AgentChannel, AgentChannelId, AgentDelivery, AgentDeliveryId, AgentDeliveryState,
    AgentInboxItem, AgentMailboxId, AgentMailboxStatus, AgentMessage, AgentMessageId,
    AgentThreadId, CorvusError, PermissionSet, PolicyLayerKind, SenderContextSnapshot,
};
use serde_json::json;
use storage_core::{AgentInboxFilter, AgentMailboxFilter, DEFAULT_PAGE_LIMIT};

use crate::audit::emit_outbox_event;

use super::{
    AgentThreadDetail, DYNAMIC_SELECTOR_LIMIT, ScopedAgentMail, SendAgentMessageInput,
    SendAgentMessageResult, delivery_event_payload, delivery_expired_error, mailbox_archived_error,
    normalize_handle, trim_non_empty,
};

enum ResolvedSelector {
    Direct(AgentMailboxId),
    Group(Vec<AgentMailboxId>),
    Channel(AgentChannel),
}

impl ScopedAgentMail<'_> {
    /// Sends an agent message with atomic recipient resolution, idempotent replay,
    /// thread inheritance, and transactional outbox event emission.
    pub async fn send_message(
        &self,
        input: SendAgentMessageInput,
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
        if input.parts.is_empty() {
            return Err(CorvusError::Validation {
                code: "agent_message.empty_parts".to_owned(),
                detail: "agent message must contain at least one content part".to_owned(),
            });
        }

        let idempotency_key = trim_non_empty(input.idempotency_key);
        if let Some(ref key) = idempotency_key
            && let Some(existing) = self
                .store()
                .find_message_by_idempotency(sender.id, key)
                .await?
        {
            let deliveries = self
                .store()
                .list_deliveries_for_message(existing.id)
                .await?;
            return Ok(SendAgentMessageResult {
                message: existing,
                deliveries,
                idempotent_replay: true,
            });
        }

        let thread_id = self
            .resolve_thread_id(input.thread_id, input.in_reply_to)
            .await?;
        let (to_mailbox_ids, cc_mailbox_ids, resolved_channel_id, recipient_ids) = self
            .resolve_all_recipients(
                sender.id,
                &input.to,
                &input.cc,
                input.channel_id,
                input.channel_slug.as_deref(),
            )
            .await?;

        let now = Utc::now();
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
            idempotency_key,
            requires_ack: input.requires_ack,
            ack_deadline_at: input.ack_deadline_at,
            expires_at: input.expires_at,
            metadata: if input.metadata.is_null() {
                json!({})
            } else {
                input.metadata
            },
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

        self.store()
            .insert_message_with_deliveries(&message, &deliveries)
            .await?;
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

    /// Polls an owned mailbox's inbox, optionally transitioning `Queued -> Delivered`.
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

        filter.recipient_mailbox_id = mailbox_id;
        let mut items = self.store().list_inbox(&filter).await?;
        if mark_delivered {
            let now = Utc::now();
            for item in &mut items {
                if item.delivery.state == AgentDeliveryState::Queued {
                    item.delivery.state = AgentDeliveryState::Delivered;
                    item.delivery.delivered_at = Some(now);
                    item.delivery.updated_at = now;
                    self.store().update_delivery_state(&item.delivery).await?;
                }
            }
        }
        Ok(items)
    }

    /// Reads an agent thread after verifying caller owns a participating mailbox (or holds `agent_mail:admin`).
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

        let mut deliveries = Vec::new();
        let mut participants = HashSet::new();
        for msg in &messages {
            participants.insert(msg.sender_mailbox_id);
            participants.extend(msg.to_mailbox_ids.iter().copied());
            participants.extend(msg.cc_mailbox_ids.iter().copied());
            for d in self.store().list_deliveries_for_message(msg.id).await? {
                participants.insert(d.recipient_mailbox_id);
                deliveries.push(d);
            }
        }

        if !self.has_workspace_cap(PermissionSet::AGENT_MAIL_ADMIN) {
            let authorized = match mailbox_id {
                Some(mid) => participants.contains(&mid),
                None => {
                    let principal_id = self.workspace.principal().id;
                    let mut found = false;
                    for &pid in &participants {
                        if let Some(mbx) = self.store().get_mailbox(pid).await?
                            && mbx.owner_principal_id == principal_id
                        {
                            found = true;
                            break;
                        }
                    }
                    found
                }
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
                return Err(CorvusError::PolicyDenied {
                    layer: PolicyLayerKind::Principal,
                    code: "policy.agent_thread_not_participant".to_owned(),
                    required_capability: Some("agent_mail:admin".to_owned()),
                    detail: format!(
                        "caller does not own a participating mailbox in thread '{thread_id}'"
                    ),
                    remediation: Some(
                        "Read only threads involving your own mailboxes or grant agent_mail:admin."
                            .to_owned(),
                    ),
                });
            }
        }

        Ok(AgentThreadDetail {
            thread_id,
            messages,
            deliveries,
        })
    }

    /// Marks an owned delivery as `Read` and emits `agent_mail.delivery.read`.
    pub async fn mark_read(
        &self,
        delivery_id: AgentDeliveryId,
    ) -> Result<AgentDelivery, CorvusError> {
        let mut delivery = self
            .load_owned_delivery(delivery_id, "agent_mail.delivery.read")
            .await?;
        match delivery.state {
            AgentDeliveryState::Expired => return Err(delivery_expired_error(delivery_id)),
            AgentDeliveryState::Read | AgentDeliveryState::Acked | AgentDeliveryState::Nacked => {
                return Ok(delivery);
            }
            AgentDeliveryState::Queued | AgentDeliveryState::Delivered => {}
        }
        let now = Utc::now();
        delivery.state = AgentDeliveryState::Read;
        delivery.delivered_at.get_or_insert(now);
        delivery.read_at = Some(now);
        delivery.updated_at = now;
        self.store().update_delivery_state(&delivery).await?;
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

    /// Acknowledges an owned delivery (`Acked`) and emits `agent_mail.delivery.acked`.
    pub async fn ack_delivery(
        &self,
        delivery_id: AgentDeliveryId,
    ) -> Result<AgentDelivery, CorvusError> {
        let mut delivery = self
            .load_owned_delivery(delivery_id, "agent_mail.delivery.ack")
            .await?;
        match delivery.state {
            AgentDeliveryState::Expired => return Err(delivery_expired_error(delivery_id)),
            AgentDeliveryState::Nacked => {
                return Err(CorvusError::Conflict {
                    code: "agent_delivery.already_nacked".to_owned(),
                    detail: format!("delivery '{delivery_id}' was already nacked"),
                });
            }
            AgentDeliveryState::Acked => return Ok(delivery),
            AgentDeliveryState::Queued
            | AgentDeliveryState::Delivered
            | AgentDeliveryState::Read => {}
        }
        let now = Utc::now();
        delivery.state = AgentDeliveryState::Acked;
        delivery.delivered_at.get_or_insert(now);
        delivery.read_at.get_or_insert(now);
        delivery.acked_at = Some(now);
        delivery.updated_at = now;
        self.store().update_delivery_state(&delivery).await?;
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

    /// Negatively acknowledges an owned delivery (`Nacked`) and emits `agent_mail.delivery.nacked`.
    pub async fn nack_delivery(
        &self,
        delivery_id: AgentDeliveryId,
        reason: Option<String>,
    ) -> Result<AgentDelivery, CorvusError> {
        let mut delivery = self
            .load_owned_delivery(delivery_id, "agent_mail.delivery.nack")
            .await?;
        match delivery.state {
            AgentDeliveryState::Expired => return Err(delivery_expired_error(delivery_id)),
            AgentDeliveryState::Acked => {
                return Err(CorvusError::Conflict {
                    code: "agent_delivery.already_acked".to_owned(),
                    detail: format!("delivery '{delivery_id}' was already acknowledged"),
                });
            }
            AgentDeliveryState::Nacked => return Ok(delivery),
            AgentDeliveryState::Queued
            | AgentDeliveryState::Delivered
            | AgentDeliveryState::Read => {}
        }
        let now = Utc::now();
        delivery.state = AgentDeliveryState::Nacked;
        delivery.delivered_at.get_or_insert(now);
        delivery.read_at.get_or_insert(now);
        delivery.nack_reason = trim_non_empty(reason);
        delivery.updated_at = now;
        self.store().update_delivery_state(&delivery).await?;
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

    async fn resolve_thread_id(
        &self,
        explicit: Option<AgentThreadId>,
        in_reply_to: Option<AgentMessageId>,
    ) -> Result<AgentThreadId, CorvusError> {
        if let Some(tid) = explicit {
            return Ok(tid);
        }
        if let Some(parent_id) = in_reply_to {
            let parent = self.store().get_message(parent_id).await?.ok_or_else(|| {
                CorvusError::NotFound {
                    resource: "agent_message",
                    id: parent_id.to_string(),
                }
            })?;
            return Ok(parent.thread_id);
        }
        Ok(AgentThreadId::new_v7())
    }

    async fn resolve_all_recipients(
        &self,
        sender_id: AgentMailboxId,
        to: &[String],
        cc: &[String],
        channel_id: Option<AgentChannelId>,
        channel_slug: Option<&str>,
    ) -> Result<
        (
            Vec<AgentMailboxId>,
            Vec<AgentMailboxId>,
            Option<AgentChannelId>,
            Vec<AgentMailboxId>,
        ),
        CorvusError,
    > {
        let mut to_ids = Vec::new();
        let mut to_seen = HashSet::new();
        let mut cc_ids = Vec::new();
        let mut cc_seen = HashSet::new();
        let mut channels = Vec::new();
        let mut primary_channel_id = None;

        if let Some(chan) = self
            .resolve_explicit_channel(channel_id, channel_slug)
            .await?
        {
            primary_channel_id = Some(chan.id);
            channels.push(chan);
        }

        for raw in to {
            match self.resolve_selector(raw, sender_id).await? {
                ResolvedSelector::Direct(id) => push_unique(&mut to_ids, &mut to_seen, id),
                ResolvedSelector::Group(ids) => {
                    for id in ids {
                        push_unique(&mut to_ids, &mut to_seen, id);
                    }
                }
                ResolvedSelector::Channel(chan) => {
                    primary_channel_id.get_or_insert(chan.id);
                    channels.push(chan);
                }
            }
        }
        for raw in cc {
            match self.resolve_selector(raw, sender_id).await? {
                ResolvedSelector::Direct(id) if !to_seen.contains(&id) => {
                    push_unique(&mut cc_ids, &mut cc_seen, id);
                }
                ResolvedSelector::Direct(_) => {}
                ResolvedSelector::Group(ids) => {
                    for id in ids {
                        if !to_seen.contains(&id) {
                            push_unique(&mut cc_ids, &mut cc_seen, id);
                        }
                    }
                }
                ResolvedSelector::Channel(chan) => {
                    primary_channel_id.get_or_insert(chan.id);
                    channels.push(chan);
                }
            }
        }

        let mut recipients = Vec::new();
        let mut rec_seen = HashSet::new();
        for &id in to_ids.iter().chain(cc_ids.iter()) {
            push_unique(&mut recipients, &mut rec_seen, id);
        }
        for chan in &channels {
            for &member_id in &chan.member_mailbox_ids {
                if member_id == sender_id {
                    continue;
                }
                if let Some(member) = self.store().get_mailbox(member_id).await?
                    && member.status != AgentMailboxStatus::Archived
                {
                    push_unique(&mut recipients, &mut rec_seen, member_id);
                }
            }
        }

        if recipients.is_empty() {
            return Err(CorvusError::Validation {
                code: "agent_message.no_recipients".to_owned(),
                detail: "message resolved to zero eligible recipients".to_owned(),
            });
        }
        Ok((to_ids, cc_ids, primary_channel_id, recipients))
    }

    async fn resolve_explicit_channel(
        &self,
        channel_id: Option<AgentChannelId>,
        channel_slug: Option<&str>,
    ) -> Result<Option<AgentChannel>, CorvusError> {
        let by_id = match channel_id {
            Some(cid) => Some(self.load_channel(cid, true).await?),
            None => None,
        };
        let by_slug = match channel_slug.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(self.load_channel_by_slug(raw, true).await?),
            None => None,
        };
        match (by_id, by_slug) {
            (Some(a), Some(b)) if a.id != b.id => Err(CorvusError::Validation {
                code: "agent_message.channel_conflict".to_owned(),
                detail: format!(
                    "channel_id '{}' and channel_slug '#{}' refer to different channels",
                    a.id, b.slug
                ),
            }),
            (Some(a), _) => Ok(Some(a)),
            (None, Some(b)) => Ok(Some(b)),
            (None, None) => Ok(None),
        }
    }

    async fn resolve_selector(
        &self,
        raw: &str,
        sender_id: AgentMailboxId,
    ) -> Result<ResolvedSelector, CorvusError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(CorvusError::Validation {
                code: "agent_message.invalid_recipient".to_owned(),
                detail: "recipient selector must not be empty".to_owned(),
            });
        }
        if let Some(slug_raw) = trimmed.strip_prefix('#') {
            return Ok(ResolvedSelector::Channel(
                self.load_channel_by_slug(slug_raw, true).await?,
            ));
        }
        if let Some(role_raw) = trimmed.strip_prefix("role:") {
            let role = role_raw.trim();
            if role.is_empty() {
                return Err(CorvusError::Validation {
                    code: "agent_message.invalid_recipient".to_owned(),
                    detail: "role selector must specify a non-empty role".to_owned(),
                });
            }
            return self
                .resolve_dynamic_group(
                    AgentMailboxFilter {
                        role: Some(role.to_owned()),
                        include_archived: false,
                        limit: DYNAMIC_SELECTOR_LIMIT,
                        ..AgentMailboxFilter::default()
                    },
                    sender_id,
                )
                .await;
        }
        if let Some(cap_raw) = trimmed.strip_prefix("cap:") {
            let cap = cap_raw.trim();
            if cap.is_empty() {
                return Err(CorvusError::Validation {
                    code: "agent_message.invalid_recipient".to_owned(),
                    detail: "capability selector must specify a non-empty capability".to_owned(),
                });
            }
            return self
                .resolve_dynamic_group(
                    AgentMailboxFilter {
                        capability: Some(cap.to_owned()),
                        include_archived: false,
                        limit: DYNAMIC_SELECTOR_LIMIT,
                        ..AgentMailboxFilter::default()
                    },
                    sender_id,
                )
                .await;
        }
        if trimmed.starts_with("amx_") {
            let id: AgentMailboxId = trimmed.parse()?;
            let mbx = self.load_mailbox(id).await?;
            if mbx.status == AgentMailboxStatus::Archived {
                return Err(mailbox_archived_error(&mbx));
            }
            return Ok(ResolvedSelector::Direct(mbx.id));
        }
        let handle = normalize_handle(trimmed.strip_prefix('@').unwrap_or(trimmed))?;
        let mbx =
            self.store()
                .get_mailbox_by_handle(&handle)
                .await?
                .ok_or(CorvusError::NotFound {
                    resource: "agent_mailbox",
                    id: handle,
                })?;
        if mbx.status == AgentMailboxStatus::Archived {
            return Err(mailbox_archived_error(&mbx));
        }
        Ok(ResolvedSelector::Direct(mbx.id))
    }

    async fn resolve_dynamic_group(
        &self,
        filter: AgentMailboxFilter,
        sender_id: AgentMailboxId,
    ) -> Result<ResolvedSelector, CorvusError> {
        let peers = self.store().list_mailboxes(&filter).await?;
        let ids = peers
            .into_iter()
            .filter(|m| m.status != AgentMailboxStatus::Archived && m.id != sender_id)
            .map(|m| m.id)
            .collect();
        Ok(ResolvedSelector::Group(ids))
    }
}

fn push_unique(
    list: &mut Vec<AgentMailboxId>,
    seen: &mut HashSet<AgentMailboxId>,
    id: AgentMailboxId,
) {
    if seen.insert(id) {
        list.push(id);
    }
}
