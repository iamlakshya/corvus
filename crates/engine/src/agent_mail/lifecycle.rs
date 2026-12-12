//! Agent mailbox lifecycle, peer discovery, and channel management operations.

use std::collections::HashSet;

use chrono::{DateTime, Utc};
use core_model::{
    AgentChannel, AgentChannelId, AgentMailbox, AgentMailboxId, AgentMailboxStatus,
    AgentResumeDigest, AgentRuntimeKind, CorvusError, PermissionSet,
};
use serde_json::json;
use storage_core::{AgentMailboxFilter, StorageError};

use super::{
    CapRequirement, CreateChannelInput, DEFAULT_HEARTBEAT_TTL_SECS, DEFAULT_RESUME_RECENT_LIMIT,
    EnableMailboxInput, HeartbeatResult, MAX_HEARTBEAT_TTL_SECS, MAX_SESSION_ID_CHARS,
    ScopedAgentMail, mailbox_archived_error, mailbox_event_payload, normalize_channel_slug,
    normalize_handle, normalize_string_list, trim_non_empty,
};

impl ScopedAgentMail<'_> {
    /// Enables a new agent mailbox or reactivates an existing non-archived mailbox
    /// for `(runtime, session_id)`.
    pub async fn enable_mailbox(
        &self,
        input: EnableMailboxInput,
    ) -> Result<AgentMailbox, CorvusError> {
        self.require_workspace_cap(
            PermissionSet::AGENT_MAIL_MANAGE,
            "agent_mail.mailbox.enable",
            "agent_mailbox",
            None,
        )
        .await?;

        let handle = normalize_handle(&input.handle)?;
        let session_id = validate_session_id(&input.session_id)?;
        let heartbeat_ttl_secs = match input.heartbeat_ttl_secs {
            Some(ttl) if ttl == 0 || ttl > MAX_HEARTBEAT_TTL_SECS => {
                return Err(CorvusError::Validation {
                    code: "agent_mailbox.invalid_heartbeat_ttl".to_owned(),
                    detail: format!(
                        "heartbeat_ttl_secs must be between 1 and {MAX_HEARTBEAT_TTL_SECS}"
                    ),
                });
            }
            Some(ttl) => ttl,
            None => DEFAULT_HEARTBEAT_TTL_SECS,
        };

        let now = Utc::now();
        if let Some(mut existing) = self
            .store()
            .get_mailbox_by_session(input.runtime, &session_id)
            .await?
        {
            self.ensure_mailbox_owner(&existing, "agent_mail.mailbox.enable")
                .await?;
            if existing.status == AgentMailboxStatus::Archived {
                return Err(mailbox_archived_error(&existing));
            }
            if existing.handle != handle {
                if let Some(conflict) = self.store().get_mailbox_by_handle(&handle).await?
                    && conflict.id != existing.id
                {
                    return Err(CorvusError::Conflict {
                        code: "agent_mailbox.handle_conflict".to_owned(),
                        detail: format!("agent mailbox handle '{handle}' is already in use"),
                    });
                }
                existing.handle = handle;
            }
            apply_mailbox_updates(&mut existing, input);
            existing.status = AgentMailboxStatus::Active;
            existing.lease_generation = existing.lease_generation.saturating_add(1);
            existing.last_heartbeat_at = now;
            existing.updated_at = now;

            self.upsert_non_archived_mailbox(&existing).await?;
            let id_str = existing.id.to_string();
            self.emit_audit_and_event(
                "agent_mail.mailbox.resumed",
                "agent_mailbox",
                &id_str,
                Some("agent_mail:manage"),
                mailbox_event_payload(&existing),
                now,
            )
            .await?;
            return Ok(existing);
        }

        if self.store().get_mailbox_by_handle(&handle).await?.is_some() {
            return Err(CorvusError::Conflict {
                code: "agent_mailbox.handle_conflict".to_owned(),
                detail: format!("agent mailbox handle '{handle}' is already in use"),
            });
        }

        let display_name = trim_non_empty(input.display_name).unwrap_or_else(|| handle.clone());
        let mailbox = AgentMailbox {
            id: AgentMailboxId::new_v7(),
            handle,
            display_name,
            owner_principal_id: self.workspace.principal().id,
            runtime: input.runtime,
            session_id,
            machine_id: trim_non_empty(input.machine_id),
            workspace_root: trim_non_empty(input.workspace_root),
            git_repo: trim_non_empty(input.git_repo),
            git_branch: trim_non_empty(input.git_branch),
            swarm_id: trim_non_empty(input.swarm_id),
            parent_mailbox_id: input.parent_mailbox_id,
            role: trim_non_empty(input.role),
            capabilities: normalize_string_list(input.capabilities),
            tags: normalize_string_list(input.tags),
            status: AgentMailboxStatus::Active,
            lease_generation: 1,
            last_heartbeat_at: now,
            heartbeat_ttl_secs,
            transcript_path: trim_non_empty(input.transcript_path),
            metadata: if input.metadata.is_null() {
                json!({})
            } else {
                input.metadata
            },
            created_at: now,
            updated_at: now,
            archived_at: None,
        };

        self.store().upsert_mailbox(&mailbox).await?;
        let id_str = mailbox.id.to_string();
        self.emit_audit_and_event(
            "agent_mail.mailbox.enabled",
            "agent_mailbox",
            &id_str,
            Some("agent_mail:manage"),
            mailbox_event_payload(&mailbox),
            now,
        )
        .await?;
        Ok(mailbox)
    }

    /// Transitions `Active -> Dormant` (idempotent if already `Dormant`; `410 Gone` if `Archived`).
    pub async fn deactivate_mailbox(
        &self,
        id: AgentMailboxId,
    ) -> Result<AgentMailbox, CorvusError> {
        let id_str = id.to_string();
        self.require_workspace_cap(
            PermissionSet::AGENT_MAIL_MANAGE,
            "agent_mail.mailbox.deactivate",
            "agent_mailbox",
            Some(&id_str),
        )
        .await?;

        let mut mailbox = self
            .load_owned_mailbox(id, "agent_mail.mailbox.deactivate")
            .await?;
        match mailbox.status {
            AgentMailboxStatus::Archived => Err(mailbox_archived_error(&mailbox)),
            AgentMailboxStatus::Dormant => Ok(mailbox),
            AgentMailboxStatus::Active => {
                let now = Utc::now();
                mailbox.status = AgentMailboxStatus::Dormant;
                mailbox.updated_at = now;
                self.upsert_non_archived_mailbox(&mailbox).await?;
                self.emit_audit_and_event(
                    "agent_mail.mailbox.deactivated",
                    "agent_mailbox",
                    &id_str,
                    Some("agent_mail:manage"),
                    mailbox_event_payload(&mailbox),
                    now,
                )
                .await?;
                Ok(mailbox)
            }
        }
    }

    /// Transitions `Dormant|Active -> Active`, bumps `lease_generation`, refreshes
    /// `last_heartbeat_at`, emits `agent_mail.mailbox.resumed`, and returns an
    /// [`AgentResumeDigest`] summarizing up to 10 unread items.
    pub async fn resume_mailbox(
        &self,
        id: AgentMailboxId,
    ) -> Result<AgentResumeDigest, CorvusError> {
        let id_str = id.to_string();
        self.require_workspace_cap(
            PermissionSet::AGENT_MAIL_MANAGE,
            "agent_mail.mailbox.resume",
            "agent_mailbox",
            Some(&id_str),
        )
        .await?;

        let mut mailbox = self
            .load_owned_mailbox(id, "agent_mail.mailbox.resume")
            .await?;
        if mailbox.status == AgentMailboxStatus::Archived {
            return Err(mailbox_archived_error(&mailbox));
        }

        let now = Utc::now();
        mailbox.status = AgentMailboxStatus::Active;
        mailbox.lease_generation = mailbox.lease_generation.saturating_add(1);
        mailbox.last_heartbeat_at = now;
        mailbox.updated_at = now;
        self.upsert_non_archived_mailbox(&mailbox).await?;

        self.emit_audit_and_event(
            "agent_mail.mailbox.resumed",
            "agent_mailbox",
            &id_str,
            Some("agent_mail:manage"),
            mailbox_event_payload(&mailbox),
            now,
        )
        .await?;

        self.build_resume_digest(mailbox, now, DEFAULT_RESUME_RECENT_LIMIT)
            .await
    }

    /// Permanently archives a mailbox (terminal; idempotent if already `Archived`).
    pub async fn archive_mailbox(&self, id: AgentMailboxId) -> Result<AgentMailbox, CorvusError> {
        let id_str = id.to_string();
        self.require_workspace_cap(
            PermissionSet::AGENT_MAIL_MANAGE,
            "agent_mail.mailbox.archive",
            "agent_mailbox",
            Some(&id_str),
        )
        .await?;

        let mut mailbox = self
            .load_owned_mailbox(id, "agent_mail.mailbox.archive")
            .await?;
        if mailbox.status == AgentMailboxStatus::Archived {
            return Ok(mailbox);
        }

        let now = Utc::now();
        mailbox.status = AgentMailboxStatus::Archived;
        mailbox.archived_at = Some(now);
        mailbox.updated_at = now;
        match self.store().upsert_mailbox(&mailbox).await {
            Ok(()) => {}
            Err(StorageError::PreconditionFailed { .. }) => {
                // Concurrently archived — idempotently return the persisted archived record.
                let reloaded = self.load_mailbox(id).await?;
                return Ok(reloaded);
            }
            Err(err) => return Err(CorvusError::from(err)),
        }
        self.emit_audit_and_event(
            "agent_mail.mailbox.archived",
            "agent_mailbox",
            &id_str,
            Some("agent_mail:manage"),
            mailbox_event_payload(&mailbox),
            now,
        )
        .await?;
        Ok(mailbox)
    }

    /// Refreshes heartbeat timestamp, reactivates `Dormant -> Active`, optionally updates
    /// `git_branch`, and returns current inbox counts (`410 Gone` if `Archived`).
    pub async fn heartbeat_mailbox(
        &self,
        id: AgentMailboxId,
        git_branch: Option<String>,
    ) -> Result<HeartbeatResult, CorvusError> {
        let id_str = id.to_string();
        self.require_workspace_cap(
            PermissionSet::AGENT_MAIL_MANAGE,
            "agent_mail.mailbox.heartbeat",
            "agent_mailbox",
            Some(&id_str),
        )
        .await?;

        let mut mailbox = self
            .load_owned_mailbox(id, "agent_mail.mailbox.heartbeat")
            .await?;
        if mailbox.status == AgentMailboxStatus::Archived {
            return Err(mailbox_archived_error(&mailbox));
        }

        let was_dormant = mailbox.status == AgentMailboxStatus::Dormant;
        let now = Utc::now();
        mailbox.last_heartbeat_at = now;
        mailbox.updated_at = now;
        if was_dormant {
            mailbox.status = AgentMailboxStatus::Active;
            mailbox.lease_generation = mailbox.lease_generation.saturating_add(1);
        }
        if let Some(branch) = trim_non_empty(git_branch) {
            mailbox.git_branch = Some(branch);
        }
        self.upsert_non_archived_mailbox(&mailbox).await?;

        if was_dormant {
            self.emit_audit_and_event(
                "agent_mail.mailbox.resumed",
                "agent_mailbox",
                &id_str,
                Some("agent_mail:manage"),
                mailbox_event_payload(&mailbox),
                now,
            )
            .await?;
        }

        let (unread_count, pending_ack_count, overdue_ack_count, interrupt_count, _) =
            self.store().summarize_inbox(id, now, 0).await?;
        Ok(HeartbeatResult {
            mailbox,
            unread_count,
            pending_ack_count,
            overdue_ack_count,
            interrupt_count,
        })
    }

    /// Returns a read-only [`AgentResumeDigest`] status snapshot for an owned mailbox
    /// without mutating delivery states or heartbeat timestamps.
    pub async fn mailbox_status(
        &self,
        mailbox_id: AgentMailboxId,
        recent_limit: u32,
    ) -> Result<AgentResumeDigest, CorvusError> {
        let id_str = mailbox_id.to_string();
        self.require_workspace_cap(
            PermissionSet::AGENT_MAIL_READ,
            "agent_mail.mailbox.status",
            "agent_mailbox",
            Some(&id_str),
        )
        .await?;
        let mailbox = self
            .load_owned_mailbox(mailbox_id, "agent_mail.mailbox.status")
            .await?;
        self.build_resume_digest(mailbox, Utc::now(), recent_limit)
            .await
    }

    async fn build_resume_digest(
        &self,
        mailbox: AgentMailbox,
        now: DateTime<Utc>,
        recent_limit: u32,
    ) -> Result<AgentResumeDigest, CorvusError> {
        let (unread_count, pending_ack_count, overdue_ack_count, interrupt_count, recent_unread) =
            self.store()
                .summarize_inbox(mailbox.id, now, recent_limit)
                .await?;
        Ok(AgentResumeDigest {
            mailbox,
            unread_count,
            pending_ack_count,
            overdue_ack_count,
            interrupt_count,
            recent_unread,
        })
    }

    /// Loads a mailbox by ID and verifies caller ownership (or `agent_mail:admin`) under any
    /// agent-plane capability, logging an audit denial on ownership mismatch.
    pub async fn get_owned_mailbox(
        &self,
        id: AgentMailboxId,
        operation: &str,
    ) -> Result<AgentMailbox, CorvusError> {
        let id_str = id.to_string();
        self.require_cap(
            CapRequirement::Any {
                mask: PermissionSet::AGENT_MAIL_ALL,
                primary: PermissionSet::AGENT_MAIL_READ,
            },
            operation,
            "agent_mailbox",
            Some(&id_str),
        )
        .await?;
        self.load_owned_mailbox(id, operation).await
    }

    /// Resolves a mailbox by `(runtime, session_id)` and verifies caller ownership (or
    /// `agent_mail:admin`) under any agent-plane capability.
    pub async fn resolve_owned_mailbox_by_session(
        &self,
        runtime: AgentRuntimeKind,
        session_id: &str,
        operation: &str,
    ) -> Result<AgentMailbox, CorvusError> {
        let trimmed = session_id.trim();
        self.require_cap(
            CapRequirement::Any {
                mask: PermissionSet::AGENT_MAIL_ALL,
                primary: PermissionSet::AGENT_MAIL_READ,
            },
            operation,
            "agent_mailbox",
            Some(trimmed),
        )
        .await?;
        let mailbox = self
            .store()
            .get_mailbox_by_session(runtime, trimmed)
            .await?
            .ok_or_else(|| CorvusError::NotFound {
                resource: "agent_mailbox",
                id: format!("{}:{trimmed}", runtime.as_str()),
            })?;
        self.ensure_mailbox_owner(&mailbox, operation).await?;
        Ok(mailbox)
    }

    // -------------------------------------------------------------------------
    // Peer Discovery & Lookup
    // -------------------------------------------------------------------------

    pub async fn get_mailbox(&self, id: AgentMailboxId) -> Result<AgentMailbox, CorvusError> {
        let id_str = id.to_string();
        self.require_discover_or_read("agent_mail.mailbox.get", "agent_mailbox", Some(&id_str))
            .await?;
        self.load_mailbox(id).await
    }

    pub async fn get_mailbox_by_handle(&self, handle: &str) -> Result<AgentMailbox, CorvusError> {
        self.require_discover_or_read(
            "agent_mail.mailbox.get_by_handle",
            "agent_mailbox",
            Some(handle),
        )
        .await?;
        let normalized = normalize_handle(handle)?;
        self.store()
            .get_mailbox_by_handle(&normalized)
            .await?
            .ok_or(CorvusError::NotFound {
                resource: "agent_mailbox",
                id: normalized,
            })
    }

    pub async fn get_mailbox_by_session(
        &self,
        runtime: AgentRuntimeKind,
        session_id: &str,
    ) -> Result<AgentMailbox, CorvusError> {
        self.require_discover_or_read(
            "agent_mail.mailbox.get_by_session",
            "agent_mailbox",
            Some(session_id),
        )
        .await?;
        let trimmed = session_id.trim();
        self.store()
            .get_mailbox_by_session(runtime, trimmed)
            .await?
            .ok_or_else(|| CorvusError::NotFound {
                resource: "agent_mailbox",
                id: format!("{}:{trimmed}", runtime.as_str()),
            })
    }

    pub async fn list_peers(
        &self,
        filter: AgentMailboxFilter,
    ) -> Result<Vec<AgentMailbox>, CorvusError> {
        self.require_discover_or_read("agent_mail.mailbox.list_peers", "agent_mailbox", None)
            .await?;
        Ok(self.store().list_mailboxes(&filter).await?)
    }

    // -------------------------------------------------------------------------
    // Channels
    // -------------------------------------------------------------------------

    pub async fn create_channel(
        &self,
        input: CreateChannelInput,
    ) -> Result<AgentChannel, CorvusError> {
        self.require_workspace_cap(
            PermissionSet::AGENT_MAIL_MANAGE,
            "agent_mail.channel.create",
            "agent_channel",
            None,
        )
        .await?;

        let slug = normalize_channel_slug(&input.slug)?;
        if self.store().get_channel_by_slug(&slug).await?.is_some() {
            return Err(CorvusError::Conflict {
                code: "agent_channel.slug_exists".to_owned(),
                detail: format!("agent channel '#{slug}' already exists"),
            });
        }

        let mut members = Vec::with_capacity(input.member_mailbox_ids.len());
        let mut seen = HashSet::new();
        for member_id in input.member_mailbox_ids {
            if !seen.insert(member_id) {
                continue;
            }
            let mbx = self
                .load_owned_mailbox(member_id, "agent_mail.channel.create")
                .await?;
            if mbx.status == AgentMailboxStatus::Archived {
                return Err(mailbox_archived_error(&mbx));
            }
            members.push(member_id);
        }

        let now = Utc::now();
        let channel = AgentChannel {
            id: AgentChannelId::new_v7(),
            name: trim_non_empty(input.name).unwrap_or_else(|| slug.clone()),
            slug,
            description: trim_non_empty(input.description),
            swarm_id: trim_non_empty(input.swarm_id),
            member_mailbox_ids: members,
            archived: false,
            created_by: self.workspace.principal().id,
            created_at: now,
            updated_at: now,
        };
        self.store().upsert_channel(&channel).await?;
        let id_str = channel.id.to_string();
        self.emit_audit_and_event(
            "agent_mail.channel.created",
            "agent_channel",
            &id_str,
            Some("agent_mail:manage"),
            json!({
                "channel_id": channel.id,
                "slug": channel.slug,
                "swarm_id": channel.swarm_id,
                "member_mailbox_ids": channel.member_mailbox_ids,
            }),
            now,
        )
        .await?;
        Ok(channel)
    }

    pub async fn list_channels(
        &self,
        swarm_id: Option<&str>,
    ) -> Result<Vec<AgentChannel>, CorvusError> {
        self.require_discover_or_read("agent_mail.channel.list", "agent_channel", None)
            .await?;
        Ok(self.store().list_channels(swarm_id).await?)
    }

    pub async fn get_channel(&self, id: AgentChannelId) -> Result<AgentChannel, CorvusError> {
        let id_str = id.to_string();
        self.require_discover_or_read("agent_mail.channel.get", "agent_channel", Some(&id_str))
            .await?;
        self.load_channel(id, false).await
    }

    pub async fn get_channel_by_slug(&self, slug: &str) -> Result<AgentChannel, CorvusError> {
        self.require_discover_or_read(
            "agent_mail.channel.get_by_slug",
            "agent_channel",
            Some(slug),
        )
        .await?;
        self.load_channel_by_slug(slug, false).await
    }

    /// Resolves a channel by explicit `id`, `slug`, or both (rejecting mismatched selectors).
    pub async fn resolve_channel(
        &self,
        id: Option<AgentChannelId>,
        slug: Option<&str>,
    ) -> Result<AgentChannel, CorvusError> {
        let id_str = id.map(|cid| cid.to_string());
        let res_id = id_str.as_deref().or(slug);
        self.require_discover_or_read("agent_mail.channel.get", "agent_channel", res_id)
            .await?;
        self.resolve_optional_channel(id, slug, false)
            .await?
            .ok_or_else(|| CorvusError::Validation {
                code: "agent_channel.missing_selector".to_owned(),
                detail: "either channel_id or channel_slug must be provided".to_owned(),
            })
    }

    pub async fn join_channel(
        &self,
        channel_id: AgentChannelId,
        mailbox_id: AgentMailboxId,
    ) -> Result<AgentChannel, CorvusError> {
        let chan_str = channel_id.to_string();
        self.require_workspace_cap(
            PermissionSet::AGENT_MAIL_MANAGE,
            "agent_mail.channel.join",
            "agent_channel",
            Some(&chan_str),
        )
        .await?;

        let _ = self.load_channel(channel_id, true).await?;
        let mailbox = self
            .load_owned_mailbox(mailbox_id, "agent_mail.channel.join")
            .await?;
        if mailbox.status == AgentMailboxStatus::Archived {
            return Err(mailbox_archived_error(&mailbox));
        }

        let now = Utc::now();
        let added = self
            .store()
            .add_channel_member(channel_id, mailbox_id, now)
            .await?;
        let updated = self.load_channel(channel_id, false).await?;
        if added {
            self.emit_audit_and_event(
                "agent_mail.channel.joined",
                "agent_channel",
                &chan_str,
                Some("agent_mail:manage"),
                json!({ "channel_id": channel_id, "mailbox_id": mailbox_id }),
                now,
            )
            .await?;
        }
        Ok(updated)
    }

    pub async fn leave_channel(
        &self,
        channel_id: AgentChannelId,
        mailbox_id: AgentMailboxId,
    ) -> Result<AgentChannel, CorvusError> {
        let chan_str = channel_id.to_string();
        self.require_workspace_cap(
            PermissionSet::AGENT_MAIL_MANAGE,
            "agent_mail.channel.leave",
            "agent_channel",
            Some(&chan_str),
        )
        .await?;

        let _ = self.load_channel(channel_id, false).await?;
        let _ = self
            .load_owned_mailbox(mailbox_id, "agent_mail.channel.leave")
            .await?;

        let now = Utc::now();
        let removed = self
            .store()
            .remove_channel_member(channel_id, mailbox_id, now)
            .await?;
        let updated = self.load_channel(channel_id, false).await?;
        if removed {
            self.emit_audit_and_event(
                "agent_mail.channel.left",
                "agent_channel",
                &chan_str,
                Some("agent_mail:manage"),
                json!({ "channel_id": channel_id, "mailbox_id": mailbox_id }),
                now,
            )
            .await?;
        }
        Ok(updated)
    }
}

fn apply_mailbox_updates(existing: &mut AgentMailbox, input: EnableMailboxInput) {
    if let Some(display_name) = trim_non_empty(input.display_name) {
        existing.display_name = display_name;
    }
    if let Some(machine_id) = trim_non_empty(input.machine_id) {
        existing.machine_id = Some(machine_id);
    }
    if let Some(workspace_root) = trim_non_empty(input.workspace_root) {
        existing.workspace_root = Some(workspace_root);
    }
    if let Some(git_repo) = trim_non_empty(input.git_repo) {
        existing.git_repo = Some(git_repo);
    }
    if let Some(git_branch) = trim_non_empty(input.git_branch) {
        existing.git_branch = Some(git_branch);
    }
    if let Some(swarm_id) = trim_non_empty(input.swarm_id) {
        existing.swarm_id = Some(swarm_id);
    }
    if input.parent_mailbox_id.is_some() {
        existing.parent_mailbox_id = input.parent_mailbox_id;
    }
    if let Some(role) = trim_non_empty(input.role) {
        existing.role = Some(role);
    }
    if !input.capabilities.is_empty() {
        existing.capabilities = normalize_string_list(input.capabilities);
    }
    if !input.tags.is_empty() {
        existing.tags = normalize_string_list(input.tags);
    }
    if let Some(ttl) = input.heartbeat_ttl_secs {
        existing.heartbeat_ttl_secs = ttl;
    }
    if let Some(transcript_path) = trim_non_empty(input.transcript_path) {
        existing.transcript_path = Some(transcript_path);
    }
    if !input.metadata.is_null() {
        existing.metadata = input.metadata;
    }
}

fn validate_session_id(raw: &str) -> Result<String, CorvusError> {
    if raw
        .chars()
        .any(|ch| ch.is_control() || core_model::spotlighting::is_invisible_or_control(ch))
    {
        return Err(CorvusError::Validation {
            code: "agent_mailbox.invalid_session_id".to_owned(),
            detail: "session_id must not contain control or invisible characters".to_owned(),
        });
    }
    let trimmed = raw.trim();
    let char_len = trimmed.chars().count();
    if !(1..=MAX_SESSION_ID_CHARS).contains(&char_len) {
        return Err(CorvusError::Validation {
            code: "agent_mailbox.invalid_session_id".to_owned(),
            detail: format!("session_id must be 1..={MAX_SESSION_ID_CHARS} characters"),
        });
    }
    Ok(trimmed.to_owned())
}
