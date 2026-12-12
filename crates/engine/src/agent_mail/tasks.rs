//! Agent-plane isolated blob registration/validation and A2A task authorization/cancellation.

use std::collections::{HashMap, HashSet};

use bytes::Bytes;
use chrono::Utc;
use core_model::{
    AgentDelivery, AgentDeliveryId, AgentDeliveryState, AgentMailbox, AgentMailboxId,
    AgentMailboxStatus, AgentMessage, AgentMessageId, AgentMessageKind, AgentMessagePart,
    AgentMessagePriority, AgentTaskId, CorvusError, PermissionSet, PolicyLayerKind,
    SenderContextSnapshot,
};
use serde_json::{Map, Value, json};
use storage_core::{AgentBlobRecord, DEFAULT_PAGE_LIMIT};

use super::{MAX_AGENT_BLOB_BYTES, ScopedAgentMail, mailbox_archived_error, trim_non_empty};

const BLOB_PUT_PERMS: PermissionSet =
    PermissionSet::AGENT_MAIL_SEND.union(PermissionSet::AGENT_MAIL_MANAGE);
const BLOB_GET_PERMS: PermissionSet = PermissionSet::AGENT_MAIL_READ
    .union(PermissionSet::AGENT_MAIL_SEND)
    .union(PermissionSet::AGENT_MAIL_MANAGE);
const TASK_AUTH_PERMS: PermissionSet = BLOB_GET_PERMS;
const TASK_CANCEL_PERMS: PermissionSet = BLOB_PUT_PERMS;
const MAX_MEDIA_TYPE_LEN: usize = 256;

impl ScopedAgentMail<'_> {
    /// Stores `bytes` in CAS and registers an isolated agent-plane [`AgentBlobRecord`]
    /// owned by the caller principal.
    pub async fn put_agent_blob(
        &self,
        bytes: &[u8],
        media_type: &str,
    ) -> Result<AgentBlobRecord, CorvusError> {
        self.require_cap_mask(
            BLOB_PUT_PERMS,
            PermissionSet::AGENT_MAIL_SEND,
            false,
            "agent_mail.blob.put",
            "agent_blob",
            None,
        )
        .await?;

        if bytes.len() > MAX_AGENT_BLOB_BYTES {
            return Err(CorvusError::Validation {
                code: "agent_blob.too_large".to_owned(),
                detail: format!(
                    "agent blob size {} exceeds maximum of {MAX_AGENT_BLOB_BYTES} bytes",
                    bytes.len()
                ),
            });
        }
        let clean_media = media_type.trim();
        if clean_media.len() > MAX_MEDIA_TYPE_LEN {
            return Err(CorvusError::Validation {
                code: "agent_blob.invalid_media_type".to_owned(),
                detail: format!("media_type exceeds maximum length of {MAX_MEDIA_TYPE_LEN}"),
            });
        }
        let normalized_media = if clean_media.is_empty() {
            "application/octet-stream".to_owned()
        } else {
            clean_media.to_owned()
        };

        let meta = self
            .workspace
            .storage()
            .blobs
            .put_bytes(Bytes::copy_from_slice(bytes))
            .await?;
        let record = AgentBlobRecord {
            blob_sha256: meta.sha256,
            owner_principal_id: self.workspace.principal().id,
            size_bytes: meta.size_bytes,
            media_type: normalized_media,
            created_at: Utc::now(),
        };
        self.store().register_agent_blob(&record).await?;
        Ok(record)
    }

    /// Looks up authoritative agent-plane blob metadata for `blob_sha256`.
    ///
    /// Strictly consults the isolated `agent_blobs` registry so human email attachment
    /// digests stored in shared CAS are never exposed on the agent plane.
    pub async fn get_agent_blob_meta(
        &self,
        blob_sha256: &str,
    ) -> Result<Option<AgentBlobRecord>, CorvusError> {
        let trimmed = blob_sha256.trim();
        self.require_cap_mask(
            BLOB_GET_PERMS,
            PermissionSet::AGENT_MAIL_READ,
            false,
            "agent_mail.blob.get",
            "agent_blob",
            Some(trimmed),
        )
        .await?;
        if trimmed.is_empty() {
            return Ok(None);
        }
        Ok(self.store().get_agent_blob(trimmed, None).await?)
    }

    /// Loads up to `limit` most recent chronological messages for `task_id`, verifies that
    /// `target_mailbox_id` participates in the task, and enforces that the caller owns at
    /// least one participating mailbox (or holds `agent_mail:admin`).
    pub async fn authorize_task_messages(
        &self,
        task_id: AgentTaskId,
        target_mailbox_id: AgentMailboxId,
        limit: u32,
        operation: &str,
    ) -> Result<Vec<AgentMessage>, CorvusError> {
        let tid_str = task_id.to_string();
        self.require_cap_mask(
            TASK_AUTH_PERMS,
            PermissionSet::AGENT_MAIL_READ,
            false,
            operation,
            "agent_task",
            Some(&tid_str),
        )
        .await?;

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

        let participants = self
            .collect_task_participants(task_id, &messages, effective_limit)
            .await?;
        if !participants.contains(&target_mailbox_id) {
            return Err(CorvusError::NotFound {
                resource: "agent_task",
                id: tid_str,
            });
        }

        if !self.has_workspace_cap(PermissionSet::AGENT_MAIL_ADMIN)
            && !self.caller_owns_any_mailbox(&participants).await?
        {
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

        Ok(messages)
    }

    /// Records an engine-managed `AgentMessageKind::System` A2A task cancellation message
    /// (`metadata.a2a_action = "cancel"`) with full participation authorization, non-archived
    /// sender/target guards, audit logging, and schema-version `"1"` outbox event emission.
    pub async fn cancel_a2a_task(
        &self,
        task_id: AgentTaskId,
        target_mailbox_id: AgentMailboxId,
        sender_mailbox_id: Option<AgentMailboxId>,
        reason: Option<String>,
    ) -> Result<AgentMessage, CorvusError> {
        let tid_str = task_id.to_string();
        self.require_cap_mask(
            TASK_CANCEL_PERMS,
            PermissionSet::AGENT_MAIL_SEND,
            false,
            "agent_mail.task.cancel",
            "agent_task",
            Some(&tid_str),
        )
        .await?;

        let target = self.load_mailbox(target_mailbox_id).await?;
        if target.status == AgentMailboxStatus::Archived {
            return Err(mailbox_archived_error(&target));
        }

        let messages = self
            .authorize_task_messages(task_id, target_mailbox_id, 200, "agent_mail.task.cancel")
            .await?;
        let Some(first_msg) = messages.first() else {
            return Err(CorvusError::NotFound {
                resource: "agent_task",
                id: tid_str,
            });
        };

        let sender = self
            .resolve_cancel_sender(&messages, &target, sender_mailbox_id)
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

    /// Validates every `BlobRef` part against the isolated `agent_blobs` registry and
    /// overwrites caller-supplied `size_bytes` with the authoritative persisted byte length.
    pub(super) async fn validate_and_stamp_blob_refs(
        &self,
        parts: &mut [AgentMessagePart],
    ) -> Result<(), CorvusError> {
        let is_admin = self.has_workspace_cap(PermissionSet::AGENT_MAIL_ADMIN);
        let owner_filter = (!is_admin).then_some(self.workspace.principal().id);

        for part in parts {
            if let AgentMessagePart::BlobRef {
                blob_sha256,
                size_bytes,
                ..
            } = part
            {
                let trimmed = blob_sha256.trim().to_owned();
                if trimmed.is_empty() {
                    return Err(CorvusError::Validation {
                        code: "agent_message.invalid_blob_ref".to_owned(),
                        detail: "blob_sha256 must not be empty".to_owned(),
                    });
                }
                *blob_sha256 = trimmed;
                let Some(record) = self
                    .store()
                    .get_agent_blob(blob_sha256, owner_filter)
                    .await?
                else {
                    self.record_denied(
                        "agent_mail.message.send",
                        "agent_blob",
                        Some(blob_sha256),
                        PolicyLayerKind::Principal,
                        Some("agent_mail:admin"),
                    )
                    .await?;
                    return Err(CorvusError::PolicyDenied {
                        layer: PolicyLayerKind::Principal,
                        code: "policy.agent_blob_not_owned".to_owned(),
                        required_capability: Some("agent_mail:admin".to_owned()),
                        detail: format!(
                            "blob '{}' is not registered as an agent-plane blob owned by principal '{}'",
                            blob_sha256,
                            self.workspace.principal().id
                        ),
                        remediation: Some(
                            "Upload blobs via the agent-mail blob API before referencing them in a message."
                                .to_owned(),
                        ),
                    });
                };
                *size_bytes = record.size_bytes;
            }
        }
        Ok(())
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
        let participants = self
            .collect_task_participants(task_id, &existing, 200)
            .await?;
        if !self.caller_owns_any_mailbox(&participants).await? {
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
        let mut participants = HashSet::new();
        let mut deliveries = Vec::new();
        for msg in messages {
            participants.insert(msg.sender_mailbox_id);
            participants.extend(msg.to_mailbox_ids.iter().copied());
            participants.extend(msg.cc_mailbox_ids.iter().copied());
            for d in self.store().list_deliveries_for_message(msg.id).await? {
                participants.insert(d.recipient_mailbox_id);
                deliveries.push(d);
            }
        }
        Ok((participants, deliveries))
    }

    pub(super) async fn caller_owns_any_mailbox(
        &self,
        mailbox_ids: &HashSet<AgentMailboxId>,
    ) -> Result<bool, CorvusError> {
        let principal_id = self.workspace.principal().id;
        for &mid in mailbox_ids {
            if let Some(mbx) = self.store().get_mailbox(mid).await?
                && mbx.owner_principal_id == principal_id
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn collect_task_participants(
        &self,
        task_id: AgentTaskId,
        latest_messages: &[AgentMessage],
        limit: u32,
    ) -> Result<HashSet<AgentMailboxId>, CorvusError> {
        let (mut participants, _) = self
            .collect_participants_and_deliveries(latest_messages)
            .await?;
        if latest_messages.len() as u32 == limit {
            let earliest = self.store().list_task_messages(task_id, 1).await?;
            let (early_participants, _) =
                self.collect_participants_and_deliveries(&earliest).await?;
            participants.extend(early_participants);
        }
        Ok(participants)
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
            if sender.status == AgentMailboxStatus::Archived {
                return Err(mailbox_archived_error(&sender));
            }
            return Ok(sender);
        }

        let principal_id = self.workspace.principal().id;
        let is_admin = self.has_workspace_cap(PermissionSet::AGENT_MAIL_ADMIN);

        let mut ordered_candidates = Vec::new();
        let mut seen = HashSet::new();
        for msg in messages {
            if seen.insert(msg.sender_mailbox_id) {
                ordered_candidates.push(msg.sender_mailbox_id);
            }
            for &id in msg.to_mailbox_ids.iter().chain(&msg.cc_mailbox_ids) {
                if seen.insert(id) {
                    ordered_candidates.push(id);
                }
            }
        }
        if seen.insert(target.id) {
            ordered_candidates.push(target.id);
        }

        let mut loaded: HashMap<AgentMailboxId, AgentMailbox> = HashMap::new();
        for &cid in &ordered_candidates {
            if let Some(mbx) = self.store().get_mailbox(cid).await? {
                loaded.insert(cid, mbx);
            }
        }

        // Prefer a caller-owned non-archived participant mailbox (non-target first, then target).
        let mut archived_owned: Option<AgentMailbox> = None;
        for &cid in &ordered_candidates {
            if cid == target.id {
                continue;
            }
            if let Some(mbx) = loaded.get(&cid)
                && mbx.owner_principal_id == principal_id
            {
                if mbx.status != AgentMailboxStatus::Archived {
                    return Ok(mbx.clone());
                }
                archived_owned.get_or_insert_with(|| mbx.clone());
            }
        }
        if target.owner_principal_id == principal_id {
            return Ok(target.clone());
        }
        if !is_admin && let Some(arch) = archived_owned {
            return Err(mailbox_archived_error(&arch));
        }
        if is_admin {
            for &cid in &ordered_candidates {
                if let Some(mbx) = loaded.get(&cid)
                    && mbx.status != AgentMailboxStatus::Archived
                {
                    return Ok(mbx.clone());
                }
            }
            return Ok(target.clone());
        }

        Err(CorvusError::PolicyDenied {
            layer: PolicyLayerKind::Principal,
            code: "policy.agent_mailbox_not_owned".to_owned(),
            required_capability: Some("agent_mail:admin".to_owned()),
            detail: format!(
                "caller '{}' owns no active or dormant sender mailbox for task cancellation",
                principal_id
            ),
            remediation: Some(
                "Pass an owned non-archived sender_mailbox_id or grant agent_mail:admin."
                    .to_owned(),
            ),
        })
    }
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
