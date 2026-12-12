#![allow(clippy::expect_used, clippy::unwrap_used)]

//! In-memory [`AgentMailboxStore`] implementation for engine integration tests.

use std::collections::{HashMap, HashSet};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use core_model::{
    AgentChannel, AgentChannelId, AgentDelivery, AgentDeliveryId, AgentDeliveryState,
    AgentInboxItem, AgentLivenessState, AgentMailbox, AgentMailboxId, AgentMailboxStatus,
    AgentMessage, AgentMessageId, AgentMessagePriority, AgentRuntimeKind, AgentTaskId,
    AgentThreadId, PrincipalId,
};
use storage_core::{
    AgentBlobRecord, AgentInboxFilter, AgentMailboxFilter, AgentMailboxStore, StorageError,
    StorageResult,
};

use super::in_memory_storage::InMemoryStorage;

#[derive(Default)]
pub(super) struct AgentMailState {
    pub mailboxes: HashMap<AgentMailboxId, AgentMailbox>,
    pub channels: HashMap<AgentChannelId, AgentChannel>,
    pub messages: HashMap<AgentMessageId, AgentMessage>,
    pub deliveries: HashMap<AgentDeliveryId, AgentDelivery>,
    pub blobs: HashMap<(String, PrincipalId), AgentBlobRecord>,
}

#[async_trait]
impl AgentMailboxStore for InMemoryStorage {
    async fn upsert_mailbox(&self, mailbox: &AgentMailbox) -> StorageResult<()> {
        let mut st = self.state.lock().unwrap();
        if let Some(existing) = st.agent_mail.mailboxes.get(&mailbox.id)
            && existing.status == AgentMailboxStatus::Archived
        {
            return Err(StorageError::PreconditionFailed {
                detail: format!("cannot modify archived agent mailbox '{}'", mailbox.id),
            });
        }
        st.agent_mail.mailboxes.insert(mailbox.id, mailbox.clone());
        Ok(())
    }

    async fn get_mailbox(&self, id: AgentMailboxId) -> StorageResult<Option<AgentMailbox>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .agent_mail
            .mailboxes
            .get(&id)
            .cloned())
    }

    async fn get_mailbox_by_handle(&self, handle: &str) -> StorageResult<Option<AgentMailbox>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .agent_mail
            .mailboxes
            .values()
            .find(|m| m.handle == handle)
            .cloned())
    }

    async fn get_mailbox_by_session(
        &self,
        runtime: AgentRuntimeKind,
        session_id: &str,
    ) -> StorageResult<Option<AgentMailbox>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .agent_mail
            .mailboxes
            .values()
            .find(|m| m.runtime == runtime && m.session_id == session_id)
            .cloned())
    }

    async fn list_mailboxes(
        &self,
        filter: &AgentMailboxFilter,
    ) -> StorageResult<Vec<AgentMailbox>> {
        let st = self.state.lock().unwrap();
        let mut out: Vec<AgentMailbox> = st
            .agent_mail
            .mailboxes
            .values()
            .filter(|m| {
                if !filter.include_archived
                    && filter.status != Some(AgentMailboxStatus::Archived)
                    && m.status == AgentMailboxStatus::Archived
                {
                    return false;
                }
                if let Some(ref swarm) = filter.swarm_id
                    && m.swarm_id.as_deref() != Some(swarm.as_str())
                {
                    return false;
                }
                if let Some(rt) = filter.runtime
                    && m.runtime != rt
                {
                    return false;
                }
                if let Some(status) = filter.status
                    && m.status != status
                {
                    return false;
                }
                if let Some(owner) = filter.owner_principal_id
                    && m.owner_principal_id != owner
                {
                    return false;
                }
                if let Some(parent) = filter.parent_mailbox_id
                    && m.parent_mailbox_id != Some(parent)
                {
                    return false;
                }
                if let Some(ref role) = filter.role
                    && m.role.as_deref() != Some(role.as_str())
                {
                    return false;
                }
                if let Some(ref cap) = filter.capability
                    && !m.capabilities.iter().any(|c| c == cap)
                {
                    return false;
                }
                if let Some(ref tag) = filter.tag
                    && !m.tags.iter().any(|t| t == tag)
                {
                    return false;
                }
                if let Some(ref repo) = filter.git_repo
                    && m.git_repo.as_deref() != Some(repo.as_str())
                {
                    return false;
                }
                if let Some(ref branch) = filter.git_branch
                    && m.git_branch.as_deref() != Some(branch.as_str())
                {
                    return false;
                }
                true
            })
            .cloned()
            .collect();
        out.sort_by(|a, b| b.updated_at.cmp(&a.updated_at).then(a.id.cmp(&b.id)));
        out.truncate(filter.limit as usize);
        Ok(out)
    }

    async fn transition_mailbox_status(
        &self,
        id: AgentMailboxId,
        status: AgentMailboxStatus,
        now: DateTime<Utc>,
    ) -> StorageResult<bool> {
        let mut st = self.state.lock().unwrap();
        let Some(mbx) = st.agent_mail.mailboxes.get_mut(&id) else {
            return Ok(false);
        };
        if mbx.status == AgentMailboxStatus::Archived {
            return Ok(false);
        }
        mbx.status = status;
        if status == AgentMailboxStatus::Archived {
            mbx.archived_at = Some(mbx.archived_at.unwrap_or(now));
        }
        mbx.updated_at = now;
        Ok(true)
    }

    async fn expire_stale_heartbeats(&self, now: DateTime<Utc>) -> StorageResult<u64> {
        let mut st = self.state.lock().unwrap();
        let mut count = 0u64;
        for mbx in st.agent_mail.mailboxes.values_mut() {
            if mbx.status == AgentMailboxStatus::Active
                && mbx.liveness_at(now) == AgentLivenessState::Offline
            {
                mbx.status = AgentMailboxStatus::Dormant;
                mbx.updated_at = now;
                count += 1;
            }
        }
        Ok(count)
    }

    async fn upsert_channel(&self, channel: &AgentChannel) -> StorageResult<()> {
        self.state
            .lock()
            .unwrap()
            .agent_mail
            .channels
            .insert(channel.id, channel.clone());
        Ok(())
    }

    async fn get_channel(&self, id: AgentChannelId) -> StorageResult<Option<AgentChannel>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .agent_mail
            .channels
            .get(&id)
            .cloned())
    }

    async fn get_channel_by_slug(&self, slug: &str) -> StorageResult<Option<AgentChannel>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .agent_mail
            .channels
            .values()
            .find(|c| c.slug == slug)
            .cloned())
    }

    async fn list_channels(&self, swarm_id: Option<&str>) -> StorageResult<Vec<AgentChannel>> {
        let st = self.state.lock().unwrap();
        let mut out: Vec<AgentChannel> = st
            .agent_mail
            .channels
            .values()
            .filter(|c| swarm_id.is_none_or(|s| c.swarm_id.as_deref() == Some(s)))
            .cloned()
            .collect();
        out.sort_by(|a, b| a.slug.cmp(&b.slug));
        Ok(out)
    }

    async fn add_channel_member(
        &self,
        channel_id: AgentChannelId,
        mailbox_id: AgentMailboxId,
        now: DateTime<Utc>,
    ) -> StorageResult<bool> {
        let mut st = self.state.lock().unwrap();
        let Some(chan) = st.agent_mail.channels.get_mut(&channel_id) else {
            return Ok(false);
        };
        if chan.member_mailbox_ids.contains(&mailbox_id) {
            return Ok(false);
        }
        chan.member_mailbox_ids.push(mailbox_id);
        chan.updated_at = now;
        Ok(true)
    }

    async fn remove_channel_member(
        &self,
        channel_id: AgentChannelId,
        mailbox_id: AgentMailboxId,
        now: DateTime<Utc>,
    ) -> StorageResult<bool> {
        let mut st = self.state.lock().unwrap();
        let Some(chan) = st.agent_mail.channels.get_mut(&channel_id) else {
            return Ok(false);
        };
        let before = chan.member_mailbox_ids.len();
        chan.member_mailbox_ids.retain(|id| *id != mailbox_id);
        let removed = chan.member_mailbox_ids.len() != before;
        if removed {
            chan.updated_at = now;
        }
        Ok(removed)
    }

    async fn insert_message_with_deliveries(
        &self,
        message: &AgentMessage,
        deliveries: &[AgentDelivery],
    ) -> StorageResult<()> {
        let mut st = self.state.lock().unwrap();
        if let Some(ref key) = message.idempotency_key
            && st.agent_mail.messages.values().any(|m| {
                m.sender_mailbox_id == message.sender_mailbox_id
                    && m.idempotency_key.as_deref() == Some(key.as_str())
            })
        {
            return Err(StorageError::Conflict {
                detail: format!(
                    "duplicate idempotency_key '{key}' for sender '{}'",
                    message.sender_mailbox_id
                ),
            });
        }
        st.agent_mail.messages.insert(message.id, message.clone());
        for d in deliveries {
            st.agent_mail.deliveries.insert(d.id, d.clone());
        }
        Ok(())
    }

    async fn find_message_by_idempotency(
        &self,
        sender_mailbox_id: AgentMailboxId,
        key: &str,
    ) -> StorageResult<Option<AgentMessage>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .agent_mail
            .messages
            .values()
            .find(|m| {
                m.sender_mailbox_id == sender_mailbox_id
                    && m.idempotency_key.as_deref() == Some(key)
            })
            .cloned())
    }

    async fn get_message(&self, id: AgentMessageId) -> StorageResult<Option<AgentMessage>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .agent_mail
            .messages
            .get(&id)
            .cloned())
    }

    async fn list_thread_messages(
        &self,
        thread_id: AgentThreadId,
        limit: u32,
    ) -> StorageResult<Vec<AgentMessage>> {
        let st = self.state.lock().unwrap();
        let mut out: Vec<AgentMessage> = st
            .agent_mail
            .messages
            .values()
            .filter(|m| m.thread_id == thread_id)
            .cloned()
            .collect();
        out.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
        out.truncate(limit as usize);
        Ok(out)
    }

    async fn list_task_messages(
        &self,
        task_id: AgentTaskId,
        limit: u32,
    ) -> StorageResult<Vec<AgentMessage>> {
        let st = self.state.lock().unwrap();
        let mut out: Vec<AgentMessage> = st
            .agent_mail
            .messages
            .values()
            .filter(|m| m.task_id == Some(task_id))
            .cloned()
            .collect();
        out.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
        out.truncate(limit as usize);
        Ok(out)
    }

    async fn list_latest_task_messages(
        &self,
        task_id: AgentTaskId,
        limit: u32,
    ) -> StorageResult<Vec<AgentMessage>> {
        let st = self.state.lock().unwrap();
        let mut out: Vec<AgentMessage> = st
            .agent_mail
            .messages
            .values()
            .filter(|m| m.task_id == Some(task_id))
            .cloned()
            .collect();
        out.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(b.id.cmp(&a.id)));
        out.truncate(limit as usize);
        out.reverse();
        Ok(out)
    }

    async fn get_delivery(&self, id: AgentDeliveryId) -> StorageResult<Option<AgentDelivery>> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .agent_mail
            .deliveries
            .get(&id)
            .cloned())
    }

    async fn list_deliveries_for_message(
        &self,
        message_id: AgentMessageId,
    ) -> StorageResult<Vec<AgentDelivery>> {
        self.list_deliveries_for_messages(&[message_id]).await
    }

    async fn list_deliveries_for_messages(
        &self,
        message_ids: &[AgentMessageId],
    ) -> StorageResult<Vec<AgentDelivery>> {
        if message_ids.is_empty() {
            return Ok(Vec::new());
        }
        let wanted: HashSet<AgentMessageId> = message_ids.iter().copied().collect();
        let st = self.state.lock().unwrap();
        let mut out: Vec<AgentDelivery> = st
            .agent_mail
            .deliveries
            .values()
            .filter(|d| wanted.contains(&d.message_id))
            .cloned()
            .collect();
        out.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
        Ok(out)
    }

    async fn list_inbox(&self, filter: &AgentInboxFilter) -> StorageResult<Vec<AgentInboxItem>> {
        let st = self.state.lock().unwrap();
        let eval_now = filter.now.unwrap_or_else(Utc::now);
        let exclude_expired =
            !filter.include_expired && !filter.states.contains(&AgentDeliveryState::Expired);
        let mut out: Vec<AgentInboxItem> = st
            .agent_mail
            .deliveries
            .values()
            .filter(|d| d.recipient_mailbox_id == filter.recipient_mailbox_id)
            .filter(|d| {
                if !exclude_expired {
                    return true;
                }
                if d.state == AgentDeliveryState::Expired {
                    return false;
                }
                matches!(
                    d.state,
                    AgentDeliveryState::Acked | AgentDeliveryState::Nacked
                ) || d.expires_at.is_none_or(|exp| exp > eval_now)
            })
            .filter(|d| filter.states.is_empty() || filter.states.contains(&d.state))
            .filter(|d| {
                !filter.unread_only
                    || matches!(
                        d.state,
                        AgentDeliveryState::Queued | AgentDeliveryState::Delivered
                    )
            })
            .filter_map(|d| {
                let msg = st.agent_mail.messages.get(&d.message_id)?;
                if filter.requires_ack_only
                    && (!msg.requires_ack
                        || matches!(
                            d.state,
                            AgentDeliveryState::Acked
                                | AgentDeliveryState::Nacked
                                | AgentDeliveryState::Expired
                        ))
                {
                    return None;
                }
                if let Some(cid) = filter.channel_id
                    && msg.channel_id != Some(cid)
                {
                    return None;
                }
                if let Some(tid) = filter.thread_id
                    && msg.thread_id != tid
                {
                    return None;
                }
                if let Some(task_id) = filter.task_id
                    && msg.task_id != Some(task_id)
                {
                    return None;
                }
                if let Some(min_prio) = filter.min_priority
                    && msg.priority < min_prio
                {
                    return None;
                }
                if let Some(kind) = filter.kind
                    && msg.kind != kind
                {
                    return None;
                }
                Some(AgentInboxItem {
                    delivery: d.clone(),
                    message: msg.clone(),
                })
            })
            .collect();
        out.sort_by(|a, b| {
            b.delivery
                .created_at
                .cmp(&a.delivery.created_at)
                .then(b.delivery.id.cmp(&a.delivery.id))
        });
        out.truncate(filter.limit as usize);
        Ok(out)
    }

    async fn transition_delivery_state(
        &self,
        delivery: &AgentDelivery,
        expected_states: &[AgentDeliveryState],
    ) -> StorageResult<bool> {
        if expected_states.is_empty() {
            return Ok(false);
        }
        let mut st = self.state.lock().unwrap();
        let Some(existing) = st.agent_mail.deliveries.get_mut(&delivery.id) else {
            return Ok(false);
        };
        if !expected_states.contains(&existing.state) {
            return Ok(false);
        }
        *existing = delivery.clone();
        Ok(true)
    }

    async fn expire_stale_deliveries(&self, now: DateTime<Utc>) -> StorageResult<u64> {
        let mut st = self.state.lock().unwrap();
        let mut count = 0u64;
        for d in st.agent_mail.deliveries.values_mut() {
            if matches!(
                d.state,
                AgentDeliveryState::Queued
                    | AgentDeliveryState::Delivered
                    | AgentDeliveryState::Read
            ) && let Some(exp) = d.expires_at
                && exp <= now
            {
                d.state = AgentDeliveryState::Expired;
                d.updated_at = now;
                count += 1;
            }
        }
        Ok(count)
    }

    async fn summarize_inbox(
        &self,
        mailbox_id: AgentMailboxId,
        now: DateTime<Utc>,
        recent_limit: u32,
    ) -> StorageResult<(u64, u64, u64, u64, Vec<AgentInboxItem>)> {
        let st = self.state.lock().unwrap();
        let mut unread_count = 0u64;
        let mut pending_ack_count = 0u64;
        let mut overdue_ack_count = 0u64;
        let mut interrupt_count = 0u64;
        let mut recent_unread = Vec::new();

        for d in st
            .agent_mail
            .deliveries
            .values()
            .filter(|d| d.recipient_mailbox_id == mailbox_id)
            .filter(|d| d.expires_at.is_none_or(|exp| exp > now))
        {
            let Some(msg) = st.agent_mail.messages.get(&d.message_id) else {
                continue;
            };
            let is_unread = matches!(
                d.state,
                AgentDeliveryState::Queued | AgentDeliveryState::Delivered
            );
            if is_unread {
                unread_count += 1;
                if msg.priority == AgentMessagePriority::Interrupt {
                    interrupt_count += 1;
                }
                recent_unread.push(AgentInboxItem {
                    delivery: d.clone(),
                    message: msg.clone(),
                });
            }
            if msg.requires_ack
                && matches!(
                    d.state,
                    AgentDeliveryState::Queued
                        | AgentDeliveryState::Delivered
                        | AgentDeliveryState::Read
                )
            {
                pending_ack_count += 1;
                if let Some(deadline) = msg.ack_deadline_at
                    && deadline <= now
                {
                    overdue_ack_count += 1;
                }
            }
        }

        recent_unread.sort_by(|a, b| {
            b.delivery
                .created_at
                .cmp(&a.delivery.created_at)
                .then(b.delivery.id.cmp(&a.delivery.id))
        });
        recent_unread.truncate(recent_limit as usize);

        Ok((
            unread_count,
            pending_ack_count,
            overdue_ack_count,
            interrupt_count,
            recent_unread,
        ))
    }

    async fn register_agent_blob(&self, record: &AgentBlobRecord) -> StorageResult<()> {
        let mut st = self.state.lock().unwrap();
        st.agent_mail
            .blobs
            .entry((record.blob_sha256.clone(), record.owner_principal_id))
            .or_insert_with(|| record.clone());
        Ok(())
    }

    async fn get_agent_blob(
        &self,
        blob_sha256: &str,
        owner_principal_id: Option<PrincipalId>,
    ) -> StorageResult<Option<AgentBlobRecord>> {
        let st = self.state.lock().unwrap();
        if let Some(owner) = owner_principal_id {
            return Ok(st
                .agent_mail
                .blobs
                .get(&(blob_sha256.to_owned(), owner))
                .cloned());
        }
        let mut matches: Vec<&AgentBlobRecord> = st
            .agent_mail
            .blobs
            .values()
            .filter(|r| r.blob_sha256 == blob_sha256)
            .collect();
        matches.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then(a.owner_principal_id.cmp(&b.owner_principal_id))
        });
        Ok(matches.first().copied().cloned())
    }
}
