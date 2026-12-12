//! Workspace-scoped Corvus Agent Mail domain engine (`ScopedAgentMail`).
//!
//! Operates strictly on the agent coordination plane (`account_id: None`), isolated from
//! human email accounts, OAuth tokens, and outbound SMTP/IMAP/JMAP drivers. Enforces
//! two-layer workspace permissions (`L1 Instance ∩ L4 Principal`), mailbox ownership
//! (`owner_principal_id == principal.id || AGENT_MAIL_ADMIN`), atomic recipient
//! validation (rejecting direct sends to `Archived` mailboxes with `410 Gone`),
//! idempotent message creation, and outbox event emission.

mod a2a_outbound;
mod a2a_send;
mod lifecycle;
mod messaging;
mod recipients;
mod tasks;

use std::collections::HashSet;

use chrono::{DateTime, Utc};
use core_model::{
    AgentChannel, AgentChannelId, AgentDelivery, AgentDeliveryId, AgentMailbox, AgentMailboxId,
    AgentMessage, AgentMessageId, AgentMessageKind, AgentMessagePart, AgentMessagePriority,
    AgentRuntimeKind, AgentTaskId, AgentThreadId, CorvusError, PermissionSet, PolicyLayerKind,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use storage_core::{AgentMailboxFilter, AgentMailboxStore, StorageBundle, StorageError};

use crate::audit::{AuditRecord, append_audit, emit_outbox_event, ensure_active_principal};
use crate::guardrails::policy_denied_error;
use crate::workspace::ScopedWorkspace;

pub use a2a_outbound::{
    A2A_MAILBOX_EXTENSION_URI, MAX_A2A_DISCOVER_BYTES, MAX_A2A_SEND_RESPONSE_BYTES,
    RemoteA2aDiscoverInput, RemoteA2aResponse, RemoteA2aSendInput,
};
pub use a2a_send::{A2aMessagePartInput, A2aSenderHint, SendA2aMessageInput, SendA2aMessageResult};
pub use tasks::{AuthorizedTask, AuthorizedTaskEntry};

/// Default heartbeat TTL applied to newly enabled agent mailboxes (5 minutes).
pub const DEFAULT_HEARTBEAT_TTL_SECS: u64 = 300;

/// Maximum permitted heartbeat TTL (30 days) for cross-backend SQLite/PostgreSQL parity.
pub const MAX_HEARTBEAT_TTL_SECS: u64 = 30 * 24 * 60 * 60;

/// Default number of recent unread items included in a [`core_model::AgentResumeDigest`].
pub const DEFAULT_RESUME_RECENT_LIMIT: u32 = 10;

/// Maximum single agent-plane blob size accepted by [`ScopedAgentMail::put_agent_blob`] (16 MiB).
pub const MAX_AGENT_BLOB_BYTES: usize = 16 * 1024 * 1024;

/// Maximum combined `to` + `cc` recipient selectors allowed in a single agent message.
pub const MAX_RECIPIENT_SELECTORS: usize = 64;

/// Maximum content parts allowed in a single agent message.
pub const MAX_MESSAGE_PARTS: usize = 32;

/// Maximum deduplicated recipient mailboxes resolved for a single agent message.
pub const MAX_RESOLVED_RECIPIENTS: usize = 256;

/// Maximum Unicode scalar character count allowed for an agent message `subject`.
pub const MAX_SUBJECT_CHARS: usize = 512;

/// Maximum Unicode scalar character count allowed for an agent mailbox `session_id`.
pub const MAX_SESSION_ID_CHARS: usize = 256;

/// Maximum serialized JSON byte size allowed for an agent message `metadata` object (64 KiB).
pub const MAX_METADATA_BYTES: usize = 65_536;

pub(super) const MAX_IDENTIFIER_LEN: usize = 128;
pub(super) const DYNAMIC_SELECTOR_LIMIT: u32 = 1_000;
const DISCOVER_OR_READ: PermissionSet =
    PermissionSet::AGENT_MAIL_DISCOVER.union(PermissionSet::AGENT_MAIL_READ);

/// Typed capability requirement evaluated against both L1 (instance) and L4 (principal).
#[derive(Debug, Clone, Copy)]
pub(super) enum CapRequirement {
    /// Every bit in the mask must be present.
    All(PermissionSet),
    /// At least one bit in `mask` must be present; `primary` names the representative capability in errors.
    Any {
        mask: PermissionSet,
        primary: PermissionSet,
    },
}

impl CapRequirement {
    const fn is_satisfied_by(self, perms: PermissionSet) -> bool {
        match self {
            Self::All(mask) => perms.contains(mask),
            Self::Any { mask, .. } => perms.intersects(mask),
        }
    }

    const fn primary(self) -> PermissionSet {
        match self {
            Self::All(mask) => mask,
            Self::Any { primary, .. } => primary,
        }
    }
}

/// Input payload for [`ScopedAgentMail::enable_mailbox`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnableMailboxInput {
    pub handle: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default)]
    pub runtime: AgentRuntimeKind,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_mailbox_id: Option<AgentMailboxId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat_ttl_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transcript_path: Option<String>,
    #[serde(default)]
    pub metadata: Value,
}

/// Input payload for [`ScopedAgentMail::create_channel`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateChannelInput {
    pub slug: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm_id: Option<String>,
    #[serde(default)]
    pub member_mailbox_ids: Vec<AgentMailboxId>,
}

/// Input payload for [`ScopedAgentMail::send_message`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendAgentMessageInput {
    pub sender_mailbox_id: AgentMailboxId,
    #[serde(default)]
    pub to: Vec<String>,
    #[serde(default)]
    pub cc: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_id: Option<AgentChannelId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel_slug: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<AgentThreadId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_reply_to: Option<AgentMessageId>,
    #[serde(default)]
    pub kind: AgentMessageKind,
    #[serde(default)]
    pub priority: AgentMessagePriority,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default)]
    pub parts: Vec<AgentMessagePart>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<AgentTaskId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    #[serde(default)]
    pub requires_ack: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ack_deadline_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub metadata: Value,
}

/// Result returned by [`ScopedAgentMail::send_message`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendAgentMessageResult {
    pub message: AgentMessage,
    pub deliveries: Vec<AgentDelivery>,
    pub idempotent_replay: bool,
}

/// Liveness and inbox counter snapshot returned by [`ScopedAgentMail::heartbeat_mailbox`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatResult {
    pub mailbox: AgentMailbox,
    pub unread_count: u64,
    pub pending_ack_count: u64,
    pub overdue_ack_count: u64,
    pub interrupt_count: u64,
}

/// Ordered conversation view returned by [`ScopedAgentMail::read_thread`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentThreadDetail {
    pub thread_id: AgentThreadId,
    pub messages: Vec<AgentMessage>,
    #[serde(default)]
    pub deliveries: Vec<AgentDelivery>,
}

/// Background maintenance helper for `WorkerLoop` to concurrently expire stale heartbeats
/// (`-> Dormant`) and stale deliveries (`-> Expired`). Returns `(dormant_mailboxes, expired_deliveries)`.
pub async fn sweep_agent_mail_maintenance(
    storage: &StorageBundle,
    now: DateTime<Utc>,
) -> Result<(u64, u64), CorvusError> {
    let (dormant, expired) = tokio::try_join!(
        storage.agent_mail.expire_stale_heartbeats(now),
        storage.agent_mail.expire_stale_deliveries(now),
    )?;
    Ok((dormant, expired))
}

/// Workspace-scoped handle for Corvus Agent Mail operations.
#[derive(Clone, Copy)]
pub struct ScopedAgentMail<'a> {
    pub(super) workspace: &'a ScopedWorkspace,
}

impl<'a> ScopedAgentMail<'a> {
    #[must_use]
    pub(crate) const fn new(workspace: &'a ScopedWorkspace) -> Self {
        Self { workspace }
    }

    pub(super) fn store(&self) -> &dyn AgentMailboxStore {
        self.workspace.storage().agent_mail.as_ref()
    }

    pub(super) fn has_workspace_cap(&self, required: PermissionSet) -> bool {
        self.workspace.workspace_capabilities().contains(required)
    }

    /// Checks active principal and `L1 Instance ∩ L4 Principal` against `requirement`.
    pub(super) async fn require_cap(
        &self,
        requirement: CapRequirement,
        operation: &str,
        resource_kind: &str,
        resource_id: Option<&str>,
    ) -> Result<(), CorvusError> {
        let principal = self.workspace.principal();
        ensure_active_principal(principal)?;
        let primary = requirement.primary();
        let l1 = self.workspace.engine().instance_policy().resolve();
        if !requirement.is_satisfied_by(l1) {
            self.record_denied(
                operation,
                resource_kind,
                resource_id,
                PolicyLayerKind::Instance,
                primary.single_capability_name(),
            )
            .await?;
            return Err(policy_denied_error(
                PolicyLayerKind::Instance,
                primary,
                format!("operation '{operation}' requires capability at the instance layer"),
            ));
        }
        let eff = l1 & principal.policy.resolve();
        if !requirement.is_satisfied_by(eff) {
            self.record_denied(
                operation,
                resource_kind,
                resource_id,
                PolicyLayerKind::Principal,
                primary.single_capability_name(),
            )
            .await?;
            return Err(policy_denied_error(
                PolicyLayerKind::Principal,
                primary,
                format!("operation '{operation}' requires capability on the caller principal"),
            ));
        }
        Ok(())
    }

    pub(super) async fn require_workspace_cap(
        &self,
        required: PermissionSet,
        operation: &str,
        resource_kind: &str,
        resource_id: Option<&str>,
    ) -> Result<(), CorvusError> {
        self.require_cap(
            CapRequirement::All(required),
            operation,
            resource_kind,
            resource_id,
        )
        .await
    }

    pub(super) async fn require_discover_or_read(
        &self,
        operation: &str,
        resource_kind: &str,
        resource_id: Option<&str>,
    ) -> Result<(), CorvusError> {
        self.require_cap(
            CapRequirement::Any {
                mask: DISCOVER_OR_READ,
                primary: PermissionSet::AGENT_MAIL_DISCOVER,
            },
            operation,
            resource_kind,
            resource_id,
        )
        .await
    }

    pub(super) async fn ensure_mailbox_owner(
        &self,
        mailbox: &AgentMailbox,
        operation: &str,
    ) -> Result<(), CorvusError> {
        let principal = self.workspace.principal();
        if mailbox.owner_principal_id == principal.id
            || self.has_workspace_cap(PermissionSet::AGENT_MAIL_ADMIN)
        {
            return Ok(());
        }
        let id_str = mailbox.id.to_string();
        self.record_denied(
            operation,
            "agent_mailbox",
            Some(&id_str),
            PolicyLayerKind::Principal,
            Some("agent_mail:admin"),
        )
        .await?;
        Err(CorvusError::PolicyDenied {
            layer: PolicyLayerKind::Principal,
            code: "policy.agent_mailbox_not_owned".to_owned(),
            required_capability: Some("agent_mail:admin".to_owned()),
            detail: format!(
                "principal '{}' does not own agent mailbox '{}' ({})",
                principal.id, mailbox.handle, mailbox.id
            ),
            remediation: Some(
                "Operate on a mailbox owned by this principal or grant agent_mail:admin."
                    .to_owned(),
            ),
        })
    }

    pub(super) async fn load_owned_mailbox_ids(
        &self,
    ) -> Result<HashSet<AgentMailboxId>, CorvusError> {
        let owned = self
            .store()
            .list_mailboxes(&AgentMailboxFilter {
                owner_principal_id: Some(self.workspace.principal().id),
                include_archived: true,
                limit: DYNAMIC_SELECTOR_LIMIT,
                ..AgentMailboxFilter::default()
            })
            .await?;
        Ok(owned.into_iter().map(|m| m.id).collect())
    }

    pub(super) async fn record_denied(
        &self,
        operation: &str,
        resource_kind: &str,
        resource_id: Option<&str>,
        layer: PolicyLayerKind,
        required_capability: Option<&str>,
    ) -> Result<(), CorvusError> {
        let _ = append_audit(
            self.workspace.storage(),
            AuditRecord {
                principal: self.workspace.principal(),
                account_id: None,
                operation,
                resource_kind,
                resource_id,
                allowed: false,
                violated_layer: Some(layer),
                required_capability,
                undo_op: None,
                occurred_at: Utc::now(),
            },
        )
        .await?;
        Ok(())
    }

    pub(super) async fn emit_audit_and_event(
        &self,
        event_type: &str,
        resource_kind: &str,
        resource_id: &str,
        required_capability: Option<&str>,
        payload_json: Value,
        occurred_at: DateTime<Utc>,
    ) -> Result<(), CorvusError> {
        let _ = append_audit(
            self.workspace.storage(),
            AuditRecord {
                principal: self.workspace.principal(),
                account_id: None,
                operation: event_type,
                resource_kind,
                resource_id: Some(resource_id),
                allowed: true,
                violated_layer: None,
                required_capability,
                undo_op: None,
                occurred_at,
            },
        )
        .await?;
        emit_outbox_event(
            self.workspace.storage(),
            None,
            event_type,
            resource_kind,
            resource_id,
            payload_json,
            occurred_at,
        )
        .await
    }

    pub(super) async fn load_mailbox(
        &self,
        id: AgentMailboxId,
    ) -> Result<AgentMailbox, CorvusError> {
        self.store()
            .get_mailbox(id)
            .await?
            .ok_or_else(|| CorvusError::NotFound {
                resource: "agent_mailbox",
                id: id.to_string(),
            })
    }

    pub(super) async fn load_owned_mailbox(
        &self,
        id: AgentMailboxId,
        operation: &str,
    ) -> Result<AgentMailbox, CorvusError> {
        let mailbox = self.load_mailbox(id).await?;
        self.ensure_mailbox_owner(&mailbox, operation).await?;
        Ok(mailbox)
    }

    pub(super) async fn upsert_non_archived_mailbox(
        &self,
        mailbox: &AgentMailbox,
    ) -> Result<(), CorvusError> {
        match self.store().upsert_mailbox(mailbox).await {
            Ok(()) => Ok(()),
            Err(StorageError::PreconditionFailed { .. }) => Err(mailbox_archived_error(mailbox)),
            Err(err) => Err(CorvusError::from(err)),
        }
    }

    pub(super) async fn load_channel(
        &self,
        id: AgentChannelId,
        require_active: bool,
    ) -> Result<AgentChannel, CorvusError> {
        let id_str = id.to_string();
        let chan = self
            .store()
            .get_channel(id)
            .await?
            .ok_or(CorvusError::NotFound {
                resource: "agent_channel",
                id: id_str,
            })?;
        if require_active && chan.archived {
            return Err(channel_archived_error(&chan));
        }
        Ok(chan)
    }

    pub(super) async fn load_channel_by_slug(
        &self,
        raw_slug: &str,
        require_active: bool,
    ) -> Result<AgentChannel, CorvusError> {
        let slug = normalize_channel_slug(raw_slug)?;
        let chan = self
            .store()
            .get_channel_by_slug(&slug)
            .await?
            .ok_or(CorvusError::NotFound {
                resource: "agent_channel",
                id: slug,
            })?;
        if require_active && chan.archived {
            return Err(channel_archived_error(&chan));
        }
        Ok(chan)
    }

    pub(super) async fn resolve_optional_channel(
        &self,
        channel_id: Option<AgentChannelId>,
        channel_slug: Option<&str>,
        require_active: bool,
    ) -> Result<Option<AgentChannel>, CorvusError> {
        let by_id = match channel_id {
            Some(cid) => Some(self.load_channel(cid, require_active).await?),
            None => None,
        };
        let by_slug = match channel_slug.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(self.load_channel_by_slug(raw, require_active).await?),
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

    pub(super) async fn load_owned_delivery(
        &self,
        delivery_id: AgentDeliveryId,
        expected_mailbox_id: Option<AgentMailboxId>,
        operation: &str,
    ) -> Result<AgentDelivery, CorvusError> {
        let did_str = delivery_id.to_string();
        self.require_workspace_cap(
            PermissionSet::AGENT_MAIL_READ,
            operation,
            "agent_delivery",
            Some(&did_str),
        )
        .await?;
        let delivery =
            self.store()
                .get_delivery(delivery_id)
                .await?
                .ok_or(CorvusError::NotFound {
                    resource: "agent_delivery",
                    id: did_str.clone(),
                })?;
        let _ = self
            .load_owned_mailbox(delivery.recipient_mailbox_id, operation)
            .await?;
        if let Some(expected) = expected_mailbox_id
            && delivery.recipient_mailbox_id != expected
        {
            self.record_denied(
                operation,
                "agent_delivery",
                Some(&did_str),
                PolicyLayerKind::Principal,
                Some("agent_mail:read"),
            )
            .await?;
            return Err(CorvusError::PolicyDenied {
                layer: PolicyLayerKind::Principal,
                code: "policy.agent_delivery_mailbox_mismatch".to_owned(),
                required_capability: Some("agent_mail:read".to_owned()),
                detail: format!(
                    "delivery '{delivery_id}' belongs to a different recipient mailbox than '{expected}'"
                ),
                remediation: Some(
                    "Use the delivery's recipient mailbox identity when acknowledging or nacking."
                        .to_owned(),
                ),
            });
        }
        Ok(delivery)
    }
}

pub(super) fn mailbox_archived_error(mailbox: &AgentMailbox) -> CorvusError {
    CorvusError::Gone {
        code: "agent_mailbox.archived".to_owned(),
        detail: format!(
            "agent mailbox '{}' ({}) is permanently archived",
            mailbox.handle, mailbox.id
        ),
    }
}

pub(super) fn channel_archived_error(channel: &AgentChannel) -> CorvusError {
    CorvusError::Gone {
        code: "agent_channel.archived".to_owned(),
        detail: format!("agent channel '#{}' is archived", channel.slug),
    }
}

pub(super) fn delivery_expired_error(delivery_id: AgentDeliveryId) -> CorvusError {
    CorvusError::Conflict {
        code: "agent_delivery.expired".to_owned(),
        detail: format!("delivery '{delivery_id}' has expired"),
    }
}

pub(super) fn mailbox_event_payload(mailbox: &AgentMailbox) -> Value {
    json!({
        "mailbox_id": mailbox.id,
        "handle": mailbox.handle,
        "runtime": mailbox.runtime,
        "session_id": mailbox.session_id,
        "status": mailbox.status,
        "lease_generation": mailbox.lease_generation,
        "swarm_id": mailbox.swarm_id,
    })
}

pub(super) fn delivery_event_payload(delivery: &AgentDelivery) -> Value {
    json!({
        "delivery_id": delivery.id,
        "message_id": delivery.message_id,
        "thread_id": delivery.thread_id,
        "recipient_mailbox_id": delivery.recipient_mailbox_id,
        "state": delivery.state,
        "nack_reason": delivery.nack_reason,
    })
}

/// Validates and normalizes an agent mailbox handle (trimming whitespace, stripping a single
/// optional leading `@`, lowercasing, and enforcing `[a-z0-9._-]` up to 128 bytes).
pub fn normalize_handle(raw: &str) -> Result<String, CorvusError> {
    let trimmed = raw.trim();
    let stripped = trimmed.strip_prefix('@').unwrap_or(trimmed);
    normalize_identifier(stripped, "agent_mailbox.invalid_handle", "handle")
}

/// Validates and normalizes an agent channel slug (trimming whitespace, stripping a single
/// optional leading `#`, lowercasing, and enforcing `[a-z0-9._-]` up to 128 bytes).
pub fn normalize_channel_slug(raw: &str) -> Result<String, CorvusError> {
    let trimmed = raw.trim();
    let stripped = trimmed.strip_prefix('#').unwrap_or(trimmed);
    normalize_identifier(stripped, "agent_channel.invalid_slug", "channel slug")
}

fn normalize_identifier(
    raw: &str,
    code: &'static str,
    label: &'static str,
) -> Result<String, CorvusError> {
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized.is_empty() || normalized.len() > MAX_IDENTIFIER_LEN {
        return Err(CorvusError::Validation {
            code: code.to_owned(),
            detail: format!("{label} must be 1..={MAX_IDENTIFIER_LEN} characters"),
        });
    }
    if !normalized
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(CorvusError::Validation {
            code: code.to_owned(),
            detail: format!("{label} '{normalized}' may only contain [a-z0-9._-]"),
        });
    }
    Ok(normalized)
}

pub(super) fn trim_non_empty(value: Option<String>) -> Option<String> {
    value.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

pub(super) fn normalize_string_list(values: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(values.len());
    let mut seen = HashSet::new();
    for raw in values {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_owned()) {
            out.push(trimmed.to_owned());
        }
    }
    out
}
