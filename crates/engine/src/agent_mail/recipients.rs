//! Recipient selector resolution (`@handle`, `amx_...`, `#channel`, `role:...`, `cap:...`)
//! and bounded fan-out expansion for [`ScopedAgentMail::send_message`].

use std::collections::HashSet;

use core_model::{AgentChannel, AgentChannelId, AgentMailboxId, AgentMailboxStatus, CorvusError};
use storage_core::AgentMailboxFilter;

use super::{
    DYNAMIC_SELECTOR_LIMIT, MAX_RESOLVED_RECIPIENTS, ScopedAgentMail, mailbox_archived_error,
    normalize_handle,
};

enum ResolvedSelector {
    Direct(AgentMailboxId),
    Group(Vec<AgentMailboxId>),
    Channel(AgentChannel),
}

impl ScopedAgentMail<'_> {
    pub(super) async fn resolve_all_recipients(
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
            if to_ids.len() > MAX_RESOLVED_RECIPIENTS {
                return Err(too_many_recipients_error());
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
            if to_ids.len().saturating_add(cc_ids.len()) > MAX_RESOLVED_RECIPIENTS {
                return Err(too_many_recipients_error());
            }
        }

        let mut recipients = Vec::new();
        let mut rec_seen = HashSet::new();
        for &id in to_ids.iter().chain(cc_ids.iter()) {
            push_unique(&mut recipients, &mut rec_seen, id);
        }
        for chan in &channels {
            for &member_id in &chan.member_mailbox_ids {
                if member_id == sender_id || rec_seen.contains(&member_id) {
                    continue;
                }
                if let Some(member) = self.store().get_mailbox(member_id).await?
                    && member.status != AgentMailboxStatus::Archived
                {
                    push_unique(&mut recipients, &mut rec_seen, member_id);
                    if recipients.len() > MAX_RESOLVED_RECIPIENTS {
                        return Err(too_many_recipients_error());
                    }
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
        let handle = normalize_handle(trimmed)?;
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

fn too_many_recipients_error() -> CorvusError {
    CorvusError::Validation {
        code: "agent_message.too_many_recipients".to_owned(),
        detail: format!(
            "resolved recipient count exceeds maximum of {MAX_RESOLVED_RECIPIENTS} mailboxes"
        ),
    }
}
