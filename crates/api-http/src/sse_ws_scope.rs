//! Which events a subscriber of SSE (`/v1/events/stream`) or WebSocket (`/v1/ws`) may see.
//!
//! Subscribers need a read capability, and events must be inside their account-level and strict
//! container-intersection [`ResourceScope`].

use std::collections::BTreeSet;

use core_model::{
    AccountId, ContainerId, ContainerKind, MessageId, PermissionSet, ResourceScope, ThreadId,
};
use serde_json::Value;
use storage_core::OutboxEvent;

use crate::state::AppState;

/// Returns `true` if a subscriber with `effective_caps` and `scope` may see `event`.
///
/// Evaluated for every replayed or live event. Fail-closed when container restrictions are active
/// and container membership cannot be verified as visible.
pub(crate) async fn event_visible_to_subscriber(
    state: &AppState,
    event: &OutboxEvent,
    scope: &ResourceScope,
    effective_caps: PermissionSet,
) -> bool {
    !event.is_retired()
        && effective_caps.intersects(PermissionSet::READ_ACCESS)
        && event_in_scope(state, event, scope).await
}

async fn event_in_scope(state: &AppState, event: &OutboxEvent, scope: &ResourceScope) -> bool {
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
