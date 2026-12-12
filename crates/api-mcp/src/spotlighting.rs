//! CSPRNG prompt-injection spotlighting for untrusted email and peer agent content returned by MCP tools.
//!
//! Every untrusted email body, subject, snippet, attachment filename, and peer agent
//! field returned over MCP is enclosed in per-response 128-bit CSPRNG random-nonce delimiters:
//!
//! `<<<UNTRUSTED_EMAIL_DATA_<128bit_hex>>>` ... `<<<END_UNTRUSTED_EMAIL_DATA_<128bit_hex>>>`
//!
//! Any spoofed delimiter markers embedded inside attacker-controlled text (including JSON
//! object keys and values) are neutralized to a fixed point before wrapping so untrusted
//! content cannot break out of the data boundary and hijack downstream LLM instructions.

pub use core_model::spotlighting::{
    ANTI_INJECTION_BOUNDARY_NOTICE, MAX_SPOTLIGHT_JSON_DEPTH, SPOTLIGHT_CLOSE_PREFIX,
    SPOTLIGHT_OPEN_PREFIX, SpotlightingMetadata,
};
use core_model::spotlighting::{NonceSpotlighter, SPOOFED_DELIMITER_REPLACEMENT};
use core_model::{
    AgentChannel, AgentDelivery, AgentInboxItem, AgentMailbox, AgentMessage, AgentMessagePart,
};
use rand::{RngCore, TryRngCore, rngs::OsRng};
use serde_json::{Value, json};

/// Per-response CSPRNG spotlighter that shares one 128-bit random nonce across
/// all untrusted fields in a single MCP tool response while counting neutralized
/// delimiter-spoofing attempts.
#[derive(Debug, Clone)]
pub struct ResponseSpotlighter {
    inner: NonceSpotlighter,
}

impl Default for ResponseSpotlighter {
    fn default() -> Self {
        Self::new()
    }
}

impl ResponseSpotlighter {
    /// Creates a new [`ResponseSpotlighter`] with a fresh 128-bit OS CSPRNG hex nonce.
    #[must_use]
    pub fn new() -> Self {
        let mut bytes = [0u8; 16];
        if OsRng.try_fill_bytes(&mut bytes).is_err() {
            rand::rng().fill_bytes(&mut bytes);
        }
        Self {
            inner: NonceSpotlighter::from_nonce_bytes(bytes),
        }
    }

    #[must_use]
    pub fn nonce(&self) -> &str {
        self.inner.nonce()
    }

    #[must_use]
    pub fn open_delimiter(&self) -> &str {
        self.inner.open_delimiter()
    }

    #[must_use]
    pub fn close_delimiter(&self) -> &str {
        self.inner.close_delimiter()
    }

    /// Sanitizes any embedded delimiter-spoofing sequences in `untrusted` and wraps
    /// it inside this response's CSPRNG spotlighting delimiters.
    pub fn wrap(&mut self, untrusted: &str) -> String {
        self.inner.wrap(untrusted)
    }

    /// Wraps an optional untrusted string field, preserving `None`.
    pub fn wrap_opt(&mut self, untrusted: Option<&str>) -> Option<String> {
        self.inner.wrap_opt(untrusted)
    }

    /// Snapshots the boundary metadata to embed alongside the tool output.
    #[must_use]
    pub fn metadata(&self) -> SpotlightingMetadata {
        self.inner.metadata()
    }
}

/// Strips zero-width, BiDi-override, and control characters, then neutralizes
/// case-insensitive occurrences of opening/closing spotlighting delimiter markers
/// to a fixed point so untrusted text can never forge or re-assemble a boundary close.
#[must_use]
pub fn neutralize_spoofed_delimiters(raw: &str) -> (String, usize) {
    core_model::spotlighting::neutralize_spoofed_delimiters(raw, SPOOFED_DELIMITER_REPLACEMENT)
}

/// Spotlights an [`AgentInboxItem`] (delivery receipt + peer message).
pub(crate) fn spotlight_agent_inbox_item(
    spotlight: &mut ResponseSpotlighter,
    item: &AgentInboxItem,
) -> Value {
    json!({
        "delivery": spotlight_agent_delivery(spotlight, &item.delivery),
        "message": spotlight_agent_message(spotlight, &item.message),
    })
}

/// Spotlights an [`AgentDelivery`] receipt, wrapping any untrusted `nack_reason`.
pub(crate) fn spotlight_agent_delivery(
    spotlight: &mut ResponseSpotlighter,
    delivery: &AgentDelivery,
) -> Value {
    json!({
        "id": delivery.id,
        "message_id": delivery.message_id,
        "thread_id": delivery.thread_id,
        "recipient_mailbox_id": delivery.recipient_mailbox_id,
        "state": delivery.state,
        "delivered_at": delivery.delivered_at,
        "read_at": delivery.read_at,
        "acked_at": delivery.acked_at,
        "nack_reason": spotlight.wrap_opt(delivery.nack_reason.as_deref()),
        "expires_at": delivery.expires_at,
        "created_at": delivery.created_at,
        "updated_at": delivery.updated_at,
    })
}

/// Spotlights an [`AgentMessage`], wrapping untrusted peer sender context, subject,
/// correlation/idempotency tokens, parts, and metadata.
pub(crate) fn spotlight_agent_message(
    spotlight: &mut ResponseSpotlighter,
    msg: &AgentMessage,
) -> Value {
    let parts: Vec<Value> = msg
        .parts
        .iter()
        .map(|part| spotlight_agent_part(spotlight, part))
        .collect();
    json!({
        "id": msg.id,
        "thread_id": msg.thread_id,
        "sender_mailbox_id": msg.sender_mailbox_id,
        "sender_handle": msg.sender_handle,
        "sender_context": {
            "runtime": msg.sender_context.runtime,
            "machine_id": spotlight.wrap_opt(msg.sender_context.machine_id.as_deref()),
            "git_branch": spotlight.wrap_opt(msg.sender_context.git_branch.as_deref()),
            "role": spotlight.wrap_opt(msg.sender_context.role.as_deref()),
            "swarm_id": spotlight.wrap_opt(msg.sender_context.swarm_id.as_deref()),
        },
        "channel_id": msg.channel_id,
        "to_mailbox_ids": msg.to_mailbox_ids,
        "cc_mailbox_ids": msg.cc_mailbox_ids,
        "kind": msg.kind,
        "priority": msg.priority,
        "subject": spotlight.wrap_opt(msg.subject.as_deref()),
        "parts": parts,
        "in_reply_to": msg.in_reply_to,
        "task_id": msg.task_id,
        "correlation_id": spotlight.wrap_opt(msg.correlation_id.as_deref()),
        "idempotency_key": spotlight.wrap_opt(msg.idempotency_key.as_deref()),
        "requires_ack": msg.requires_ack,
        "ack_deadline_at": msg.ack_deadline_at,
        "expires_at": msg.expires_at,
        "metadata": spotlight_json_value(spotlight, &msg.metadata, 0),
        "created_at": msg.created_at,
    })
}

fn spotlight_agent_part(spotlight: &mut ResponseSpotlighter, part: &AgentMessagePart) -> Value {
    match part {
        AgentMessagePart::Text { text, media_type } => json!({
            "type": "text",
            "text": spotlight.wrap(text),
            "media_type": spotlight.wrap_opt(media_type.as_deref()),
        }),
        AgentMessagePart::Data { data, media_type } => json!({
            "type": "data",
            "data": spotlight_json_value(spotlight, data, 0),
            "media_type": spotlight.wrap_opt(media_type.as_deref()),
        }),
        AgentMessagePart::BlobRef {
            blob_sha256,
            filename,
            media_type,
            size_bytes,
        } => json!({
            "type": "blob_ref",
            "blob_sha256": blob_sha256,
            "filename": spotlight.wrap_opt(filename.as_deref()),
            "media_type": spotlight.wrap(media_type),
            "size_bytes": size_bytes,
        }),
        AgentMessagePart::Url {
            url,
            filename,
            media_type,
        } => json!({
            "type": "url",
            "url": spotlight.wrap(url),
            "filename": spotlight.wrap_opt(filename.as_deref()),
            "media_type": spotlight.wrap_opt(media_type.as_deref()),
        }),
        AgentMessagePart::CodeRef {
            repo,
            branch,
            commit,
            path,
            start_line,
            end_line,
        } => json!({
            "type": "code_ref",
            "repo": spotlight.wrap_opt(repo.as_deref()),
            "branch": spotlight.wrap_opt(branch.as_deref()),
            "commit": spotlight.wrap_opt(commit.as_deref()),
            "path": spotlight.wrap(path),
            "start_line": start_line,
            "end_line": end_line,
        }),
    }
}

/// Spotlights an [`AgentMailbox`] peer discovery record, wrapping all free-form peer strings
/// while keeping validated routing identifiers (`id`, `handle`, `runtime`, `status`) intact.
pub(crate) fn spotlight_agent_mailbox_peer(
    spotlight: &mut ResponseSpotlighter,
    peer: &AgentMailbox,
) -> Value {
    let capabilities: Vec<String> = peer
        .capabilities
        .iter()
        .map(|cap| spotlight.wrap(cap))
        .collect();
    let tags: Vec<String> = peer.tags.iter().map(|tag| spotlight.wrap(tag)).collect();
    json!({
        "id": peer.id,
        "handle": peer.handle,
        "display_name": spotlight.wrap(&peer.display_name),
        "owner_principal_id": peer.owner_principal_id,
        "runtime": peer.runtime,
        "session_id": spotlight.wrap(&peer.session_id),
        "machine_id": spotlight.wrap_opt(peer.machine_id.as_deref()),
        "workspace_root": spotlight.wrap_opt(peer.workspace_root.as_deref()),
        "git_repo": spotlight.wrap_opt(peer.git_repo.as_deref()),
        "git_branch": spotlight.wrap_opt(peer.git_branch.as_deref()),
        "swarm_id": spotlight.wrap_opt(peer.swarm_id.as_deref()),
        "parent_mailbox_id": peer.parent_mailbox_id,
        "role": spotlight.wrap_opt(peer.role.as_deref()),
        "capabilities": capabilities,
        "tags": tags,
        "status": peer.status,
        "lease_generation": peer.lease_generation,
        "last_heartbeat_at": peer.last_heartbeat_at,
        "heartbeat_ttl_secs": peer.heartbeat_ttl_secs,
        "transcript_path": spotlight.wrap_opt(peer.transcript_path.as_deref()),
        "metadata": spotlight_json_value(spotlight, &peer.metadata, 0),
        "created_at": peer.created_at,
        "updated_at": peer.updated_at,
        "archived_at": peer.archived_at,
    })
}

/// Spotlights an [`AgentChannel`] discovery record, wrapping untrusted `name`, `description`,
/// and `swarm_id` while keeping validated `id` and `slug` routing identifiers intact.
pub(crate) fn spotlight_agent_channel(
    spotlight: &mut ResponseSpotlighter,
    channel: &AgentChannel,
) -> Value {
    json!({
        "id": channel.id,
        "slug": channel.slug,
        "name": spotlight.wrap(&channel.name),
        "description": spotlight.wrap_opt(channel.description.as_deref()),
        "swarm_id": spotlight.wrap_opt(channel.swarm_id.as_deref()),
        "member_mailbox_ids": channel.member_mailbox_ids,
        "archived": channel.archived,
        "created_by": channel.created_by,
        "created_at": channel.created_at,
        "updated_at": channel.updated_at,
    })
}

/// Recursively spotlights all untrusted JSON string values AND object keys via
/// [`core_model::spotlighting::spotlight_json_value`], accumulating neutralized marker counts.
pub(crate) fn spotlight_json_value(
    spotlight: &mut ResponseSpotlighter,
    value: &Value,
    depth: usize,
) -> Value {
    core_model::spotlighting::spotlight_json_value(&mut spotlight.inner, value, depth)
}
