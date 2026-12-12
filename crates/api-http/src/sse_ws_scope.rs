//! Plane-isolated visibility filtering for SSE (`/v1/events/stream`) and WebSocket (`/v1/ws`).
//!
//! Enforces strict isolation between the agent coordination plane (`agent_mail.*`) and
//! the human mail plane (`!agent_mail.*`):
//! - `agent_mail.*` events require `L1 ∩ L4` to hold `AGENT_MAIL_READ` or `AGENT_MAIL_ADMIN`,
//!   and non-admin callers must own at least one mailbox referenced in the event payload.
//! - Human events require `L1 ∩ L4` to intersect `HUMAN_PLANE_READ | ADMIN` and pass the
//!   caller's account-level and strict container-intersection [`ResourceScope`] checks.

use std::collections::BTreeSet;

use core_model::{
    AccountId, AgentMailboxId, ContainerId, ContainerKind, MessageId, PermissionSet, PrincipalId,
    ResourceScope, ThreadId,
};
use serde_json::Value;
use storage_core::OutboxEvent;

use crate::state::AppState;

/// Authenticated subscriber context evaluated against every replayed or live outbox event.
#[derive(Debug, Clone)]
pub(crate) struct StreamSubscriber {
    pub principal_id: PrincipalId,
    pub scope: ResourceScope,
}

/// Evaluates whether `event` is visible to `subscriber` under pre-resolved `effective_caps`,
/// enforcing plane isolation and per-plane authorization (mailbox ownership for `agent_mail.*`,
/// strict [`ResourceScope`] for human-plane events).
pub(crate) async fn event_visible_to_subscriber(
    state: &AppState,
    event: &OutboxEvent,
    subscriber: &StreamSubscriber,
    effective_caps: PermissionSet,
) -> bool {
    if event.event_type.starts_with("agent_mail.") {
        let mailbox_ids = extract_event_mailbox_ids(&event.payload_json);
        return agent_mail_mailboxes_visible(
            state,
            &mailbox_ids,
            subscriber.principal_id,
            effective_caps,
        )
        .await;
    }

    if !effective_caps.intersects(PermissionSet::HUMAN_PLANE_READ | PermissionSet::ADMIN) {
        return false;
    }

    event_visible_to_human_scope(state, event, &subscriber.scope).await
}

/// Evaluates whether an `agent_mail.*` event referencing `mailbox_ids` is visible to `principal_id`
/// under pre-resolved `effective_caps`.
pub(crate) async fn agent_mail_mailboxes_visible(
    state: &AppState,
    mailbox_ids: &[AgentMailboxId],
    principal_id: PrincipalId,
    effective_caps: PermissionSet,
) -> bool {
    if !effective_caps.intersects(PermissionSet::AGENT_MAIL_READ | PermissionSet::AGENT_MAIL_ADMIN)
    {
        return false;
    }
    if effective_caps.contains(PermissionSet::AGENT_MAIL_ADMIN) {
        return true;
    }
    if mailbox_ids.is_empty() {
        return false;
    }

    for &mbx_id in mailbox_ids {
        if let Ok(Some(mbx)) = state.engine.storage().agent_mail.get_mailbox(mbx_id).await
            && mbx.owner_principal_id == principal_id
        {
            return true;
        }
    }
    false
}

/// Extracts all referenced [`AgentMailboxId`]s from an `agent_mail.*` event payload.
pub(crate) fn extract_event_mailbox_ids(payload: &Value) -> Vec<AgentMailboxId> {
    let mut ids = Vec::new();
    for key in ["mailbox_id", "sender_mailbox_id", "recipient_mailbox_id"] {
        if let Some(id) = parse_payload_id::<AgentMailboxId>(payload, key)
            && !ids.contains(&id)
        {
            ids.push(id);
        }
    }
    for array_key in ["recipient_mailbox_ids", "member_mailbox_ids"] {
        if let Some(arr) = payload.get(array_key).and_then(Value::as_array) {
            for item in arr {
                if let Some(id) = item.as_str().and_then(|s| s.parse::<AgentMailboxId>().ok())
                    && !ids.contains(&id)
                {
                    ids.push(id);
                }
            }
        }
    }
    ids
}

/// Evaluates BOTH account-level and container-level [`ResourceScope`] visibility for a
/// human-plane outbox event (used identically for replayed and live events). Fail-closed when
/// container restrictions are active and container membership cannot be verified as visible.
async fn event_visible_to_human_scope(
    state: &AppState,
    event: &OutboxEvent,
    scope: &ResourceScope,
) -> bool {
    let has_container_scope =
        scope.allowed_containers.is_some() || !scope.denied_containers.is_empty();

    let Some(acc_id) = event.account_id else {
        return scope.allowed_accounts.is_none()
            && scope.denied_accounts.is_empty()
            && !has_container_scope;
    };
    if !scope.is_account_visible(acc_id) {
        return false;
    }
    if !has_container_scope {
        return true;
    }

    let virtual_ids = load_virtual_container_ids(state, acc_id).await;

    // Direct container resource event.
    if event.resource_kind == "container" {
        return event
            .resource_id
            .parse::<ContainerId>()
            .ok()
            .is_some_and(|cid| scope.is_container_visible(cid));
    }

    // Explicit container hints in the event payload.
    if let Some(cid_str) = event
        .payload_json
        .get("container_id")
        .and_then(|v| v.as_str())
    {
        let Ok(cid) = cid_str.parse::<ContainerId>() else {
            return false;
        };
        if !scope.is_container_visible(cid) {
            return false;
        }
    }
    if let Some(arr) = event
        .payload_json
        .get("container_ids")
        .and_then(|v| v.as_array())
    {
        let mut cids = Vec::with_capacity(arr.len());
        for item in arr {
            let Some(cid) = item.as_str().and_then(|s| s.parse::<ContainerId>().ok()) else {
                return false;
            };
            cids.push(cid);
        }
        if !cids.is_empty() && !scope.is_message_visible(&cids, &virtual_ids) {
            return false;
        }
    }

    // Canonical message / thread container membership check (fail-closed if missing).
    match event.resource_kind.as_str() {
        "message" => {
            let Ok(msg_id) = event.resource_id.parse::<MessageId>() else {
                return false;
            };
            is_message_visible_to_scope(state, acc_id, msg_id, scope, &virtual_ids).await
        }
        "thread" => {
            let Ok(thread_id) = event.resource_id.parse::<ThreadId>() else {
                return false;
            };
            is_thread_visible_to_scope(state, acc_id, thread_id, scope, &virtual_ids).await
        }
        _ => {
            if let Some(msg_id) = parse_payload_id::<MessageId>(&event.payload_json, "message_id") {
                return is_message_visible_to_scope(state, acc_id, msg_id, scope, &virtual_ids)
                    .await;
            }
            if let Some(thread_id) = parse_payload_id::<ThreadId>(&event.payload_json, "thread_id")
            {
                return is_thread_visible_to_scope(state, acc_id, thread_id, scope, &virtual_ids)
                    .await;
            }
            true
        }
    }
}

fn parse_payload_id<T: std::str::FromStr>(payload: &Value, key: &str) -> Option<T> {
    payload
        .get(key)
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<T>().ok())
}

async fn is_message_visible_to_scope(
    state: &AppState,
    acc_id: AccountId,
    msg_id: MessageId,
    scope: &ResourceScope,
    virtual_ids: &BTreeSet<ContainerId>,
) -> bool {
    let Ok(Some(msg)) = state.engine.storage().mail.get_message(msg_id).await else {
        return false;
    };
    msg.account_id == acc_id && scope.is_message_visible(&msg.container_ids, virtual_ids)
}

async fn is_thread_visible_to_scope(
    state: &AppState,
    acc_id: AccountId,
    thread_id: ThreadId,
    scope: &ResourceScope,
    virtual_ids: &BTreeSet<ContainerId>,
) -> bool {
    let Ok(Some(thread)) = state.engine.storage().mail.get_thread(thread_id).await else {
        return false;
    };
    thread.account_id == acc_id && scope.is_message_visible(&thread.container_ids, virtual_ids)
}

async fn load_virtual_container_ids(
    state: &AppState,
    account_id: AccountId,
) -> BTreeSet<ContainerId> {
    state
        .engine
        .storage()
        .mail
        .list_containers(account_id)
        .await
        .map(|containers| {
            containers
                .into_iter()
                .filter(|c| c.kind == ContainerKind::Virtual)
                .map(|c| c.id)
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn extract_event_mailbox_ids_deduplicates_all_referenced_fields() {
        let a = AgentMailboxId::new_v7();
        let b = AgentMailboxId::new_v7();
        let c = AgentMailboxId::new_v7();
        let d = AgentMailboxId::new_v7();
        let payload = json!({
            "mailbox_id": a.to_string(),
            "sender_mailbox_id": b.to_string(),
            "recipient_mailbox_id": c.to_string(),
            "recipient_mailbox_ids": [a.to_string(), d.to_string(), "not-an-id"],
            "member_mailbox_ids": [b.to_string(), c.to_string()],
        });
        let extracted = extract_event_mailbox_ids(&payload);
        assert_eq!(extracted, vec![a, b, c, d]);
        assert!(extract_event_mailbox_ids(&json!({})).is_empty());
    }
}
