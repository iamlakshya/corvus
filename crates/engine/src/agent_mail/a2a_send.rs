//! Agent-plane isolated blob registration/validation and inbound A2A v1.0 message
//! submission (`send_a2a_message`), persisting inline raw blobs only after all
//! engine validations and participation checks pass.

use bytes::Bytes;
use chrono::Utc;
use core_model::{
    AgentMailbox, AgentMailboxId, AgentMailboxStatus, AgentMessageId, AgentMessageKind,
    AgentMessagePart, AgentMessagePriority, AgentRuntimeKind, AgentTaskId, AgentThreadId,
    CorvusError, PermissionSet, PolicyLayerKind,
};
use serde_json::Value;
use storage_core::{AgentBlobRecord, AgentMailboxFilter, DEFAULT_PAGE_LIMIT};

use super::tasks::AuthorizedTask;
use super::{
    CapRequirement, EnableMailboxInput, MAX_AGENT_BLOB_BYTES, MAX_MESSAGE_PARTS, ScopedAgentMail,
    SendAgentMessageInput, SendAgentMessageResult, mailbox_archived_error, normalize_handle,
};

const BLOB_PUT_PERMS: PermissionSet =
    PermissionSet::AGENT_MAIL_SEND.union(PermissionSet::AGENT_MAIL_MANAGE);
const BLOB_GET_PERMS: PermissionSet = PermissionSet::AGENT_MAIL_READ
    .union(PermissionSet::AGENT_MAIL_SEND)
    .union(PermissionSet::AGENT_MAIL_MANAGE);
const MAX_MEDIA_TYPE_LEN: usize = 256;

/// Input content part accepted by [`ScopedAgentMail::send_a2a_message`].
///
/// Raw-byte parts are persisted to CAS via [`ScopedAgentMail::put_agent_blob`] only after
/// all engine validations (`MAX_MESSAGE_PARTS`, sender ownership/non-archived, target
/// non-archived, existing task and thread participation) pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum A2aMessagePartInput {
    /// Already-translated native part (Text, Data, Url, BlobRef, or CodeRef).
    Native(AgentMessagePart),
    /// Inline raw binary bytes to persist to the isolated agent-plane blob store after validation.
    RawBlob {
        bytes: Vec<u8>,
        filename: Option<String>,
        media_type: String,
    },
}

/// Caller-provided sender selection hint for [`ScopedAgentMail::send_a2a_message`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum A2aSenderHint {
    /// Automatically pick the caller's first active mailbox.
    #[default]
    DefaultActive,
    /// Explicit owned sender mailbox ID.
    MailboxId(AgentMailboxId),
    /// Explicit sender handle (reuses an owned mailbox or provisions an `A2aRemote` mailbox).
    Handle(String),
}

/// Input payload for [`ScopedAgentMail::send_a2a_message`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendA2aMessageInput {
    pub target_handle: String,
    pub sender: A2aSenderHint,
    pub explicit_task_id: Option<AgentTaskId>,
    pub thread_id: Option<AgentThreadId>,
    pub correlation_id: Option<String>,
    pub parts: Vec<A2aMessagePartInput>,
    pub metadata: Value,
    pub task_message_limit: u32,
}

/// Result returned by [`ScopedAgentMail::send_a2a_message`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendA2aMessageResult {
    pub target: AgentMailbox,
    pub task_id: AgentTaskId,
    pub sent: SendAgentMessageResult,
    pub task: AuthorizedTask,
}

impl ScopedAgentMail<'_> {
    /// Stores `bytes` in CAS and registers an isolated agent-plane [`AgentBlobRecord`]
    /// owned by the caller principal.
    pub async fn put_agent_blob(
        &self,
        bytes: &[u8],
        media_type: &str,
    ) -> Result<AgentBlobRecord, CorvusError> {
        self.require_cap(
            CapRequirement::Any {
                mask: BLOB_PUT_PERMS,
                primary: PermissionSet::AGENT_MAIL_SEND,
            },
            "agent_mail.blob.put",
            "agent_blob",
            None,
        )
        .await?;

        let normalized_media = validate_blob_inputs(bytes.len(), media_type)?;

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
        self.require_cap(
            CapRequirement::Any {
                mask: BLOB_GET_PERMS,
                primary: PermissionSet::AGENT_MAIL_READ,
            },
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

    /// Authorizes and sends an inbound A2A v1.0 task message, persisting any raw-byte parts
    /// via [`Self::put_agent_blob`] **only after** all engine validations (part count, metadata,
    /// target non-archived, existing task & thread participation, sender ownership/non-archived) pass.
    pub async fn send_a2a_message(
        &self,
        input: SendA2aMessageInput,
    ) -> Result<SendA2aMessageResult, CorvusError> {
        self.require_workspace_cap(
            PermissionSet::AGENT_MAIL_SEND,
            "agent_mail.message.send",
            "agent_mailbox",
            Some(input.target_handle.trim()),
        )
        .await?;

        validate_a2a_send_payload(&input)?;

        let target_handle = normalize_handle(&input.target_handle)?;
        let target = self
            .store()
            .get_mailbox_by_handle(&target_handle)
            .await?
            .ok_or(CorvusError::NotFound {
                resource: "agent_mailbox",
                id: target_handle,
            })?;
        if target.status == AgentMailboxStatus::Archived {
            return Err(mailbox_archived_error(&target));
        }

        let task_limit = if input.task_message_limit == 0 {
            DEFAULT_PAGE_LIMIT
        } else {
            input.task_message_limit
        };
        if let Some(existing_task_id) = input.explicit_task_id {
            let probe = self
                .store()
                .list_latest_task_messages(existing_task_id, 1)
                .await?;
            if !probe.is_empty() {
                let _ = self
                    .authorize_task_inner(
                        existing_task_id,
                        target.id,
                        task_limit,
                        "agent_mail.message.send",
                        false,
                    )
                    .await?;
            }
        }
        if let Some(tid) = input.thread_id {
            self.ensure_thread_participant(tid, None).await?;
        }

        let sender_mailbox_id = self.resolve_a2a_sender_mailbox(input.sender).await?;

        let mut parts = Vec::with_capacity(input.parts.len());
        for part in input.parts {
            match part {
                A2aMessagePartInput::Native(native) => parts.push(native),
                A2aMessagePartInput::RawBlob {
                    bytes,
                    filename,
                    media_type,
                } => {
                    let record = self.put_agent_blob(&bytes, &media_type).await?;
                    parts.push(AgentMessagePart::BlobRef {
                        blob_sha256: record.blob_sha256,
                        filename,
                        media_type: record.media_type,
                        size_bytes: record.size_bytes,
                    });
                }
            }
        }

        let task_id = input.explicit_task_id.unwrap_or_else(AgentTaskId::new_v7);
        let sent = self
            .send_message(SendAgentMessageInput {
                sender_mailbox_id,
                to: vec![target.handle.clone()],
                cc: Vec::new(),
                channel_id: None,
                channel_slug: None,
                thread_id: input.thread_id,
                in_reply_to: None,
                kind: AgentMessageKind::A2aTask,
                priority: AgentMessagePriority::Normal,
                subject: None,
                parts,
                task_id: Some(task_id),
                correlation_id: input.correlation_id,
                idempotency_key: None,
                requires_ack: true,
                ack_deadline_at: None,
                expires_at: None,
                metadata: input.metadata,
            })
            .await?;

        let latest = self
            .store()
            .list_latest_task_messages(task_id, task_limit)
            .await?;
        let task = if latest.is_empty() {
            AuthorizedTask {
                messages: vec![sent.message.clone()],
                deliveries: sent.deliveries.clone(),
            }
        } else {
            let msg_ids: Vec<AgentMessageId> = latest.iter().map(|m| m.id).collect();
            let deliveries = self.store().list_deliveries_for_messages(&msg_ids).await?;
            AuthorizedTask {
                messages: latest,
                deliveries,
            }
        };

        Ok(SendA2aMessageResult {
            target,
            task_id,
            sent,
            task,
        })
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
            let AgentMessagePart::BlobRef {
                blob_sha256,
                size_bytes,
                ..
            } = part
            else {
                continue;
            };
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
        Ok(())
    }

    async fn resolve_a2a_sender_mailbox(
        &self,
        hint: A2aSenderHint,
    ) -> Result<AgentMailboxId, CorvusError> {
        let principal_id = self.workspace.principal().id;
        let is_admin = self.has_workspace_cap(PermissionSet::AGENT_MAIL_ADMIN);

        match hint {
            A2aSenderHint::MailboxId(sender_id) => {
                let sender = self
                    .load_owned_mailbox(sender_id, "agent_mail.message.send")
                    .await?;
                if sender.status == AgentMailboxStatus::Archived {
                    return Err(mailbox_archived_error(&sender));
                }
                Ok(sender.id)
            }
            A2aSenderHint::Handle(raw_handle) => {
                let normalized = normalize_handle(&raw_handle)?;
                if let Some(existing) = self.store().get_mailbox_by_handle(&normalized).await?
                    && (existing.owner_principal_id == principal_id || is_admin)
                {
                    if existing.status == AgentMailboxStatus::Archived {
                        return Err(mailbox_archived_error(&existing));
                    }
                    return Ok(existing.id);
                }
                let created = self
                    .enable_mailbox(EnableMailboxInput {
                        handle: normalized.clone(),
                        display_name: None,
                        runtime: AgentRuntimeKind::A2aRemote,
                        session_id: format!("a2a:{principal_id}:{normalized}"),
                        ..EnableMailboxInput::default()
                    })
                    .await?;
                Ok(created.id)
            }
            A2aSenderHint::DefaultActive => {
                let owned = self
                    .store()
                    .list_mailboxes(&AgentMailboxFilter {
                        owner_principal_id: Some(principal_id),
                        status: Some(AgentMailboxStatus::Active),
                        include_archived: false,
                        limit: 1,
                        ..AgentMailboxFilter::default()
                    })
                    .await?;
                owned
                    .into_iter()
                    .next()
                    .map(|m| m.id)
                    .ok_or_else(|| CorvusError::Validation {
                        code: "a2a.missing_sender_mailbox".to_owned(),
                        detail: "caller principal has no active agent mailbox; enable a mailbox or supply sender_mailbox_id / sender_handle in Corvus extension metadata".to_owned(),
                    })
            }
        }
    }
}

fn validate_a2a_send_payload(input: &SendA2aMessageInput) -> Result<(), CorvusError> {
    if input.parts.is_empty() {
        return Err(CorvusError::Validation {
            code: "a2a.empty_parts".to_owned(),
            detail: "A2A message must contain at least one content part".to_owned(),
        });
    }
    if input.parts.len() > MAX_MESSAGE_PARTS {
        return Err(CorvusError::Validation {
            code: "agent_message.too_many_parts".to_owned(),
            detail: format!(
                "A2A message has {} parts, exceeding maximum of {MAX_MESSAGE_PARTS}",
                input.parts.len()
            ),
        });
    }
    let _ = super::messaging::validate_message_metadata(&input.metadata)?;
    for part in &input.parts {
        if let A2aMessagePartInput::RawBlob {
            bytes, media_type, ..
        } = part
        {
            let _ = validate_blob_inputs(bytes.len(), media_type)?;
        }
    }
    Ok(())
}

fn validate_blob_inputs(byte_len: usize, media_type: &str) -> Result<String, CorvusError> {
    if byte_len > MAX_AGENT_BLOB_BYTES {
        return Err(CorvusError::Validation {
            code: "agent_blob.too_large".to_owned(),
            detail: format!(
                "agent blob size {byte_len} exceeds maximum of {MAX_AGENT_BLOB_BYTES} bytes"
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
    Ok(if clean_media.is_empty() {
        "application/octet-stream".to_owned()
    } else {
        clean_media.to_owned()
    })
}
