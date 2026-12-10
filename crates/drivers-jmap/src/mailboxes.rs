//! RFC 8621 Mailbox sync, role mapping, hierarchy resolution, and `Mailbox/set` CRUD.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use core_model::{AccountId, Container, ContainerId, ContainerKind, StandardContainerRole};
use engine::{ContainerCreateInput, ContainerUpdateInput, DriverCtx, DriverError, DriverResult};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use crate::client::{Invocation, JmapClient, SetError, map_set_error};
use crate::session::{CAPABILITY_CORE, CAPABILITY_MAIL};

/// RFC 8621 Section 2 Mailbox permissions (`myRights`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JmapMailboxRights {
    #[serde(default)]
    pub may_read_items: bool,
    #[serde(default)]
    pub may_add_items: bool,
    #[serde(default)]
    pub may_remove_items: bool,
    #[serde(default)]
    pub may_set_seen: bool,
    #[serde(default)]
    pub may_set_keywords: bool,
    #[serde(default)]
    pub may_create_child: bool,
    #[serde(default)]
    pub may_rename: bool,
    #[serde(default)]
    pub may_submit: bool,
    #[serde(default)]
    pub may_delete: bool,
}

/// RFC 8621 Section 2 Mailbox object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JmapMailbox {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub parent_id: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub sort_order: u64,
    #[serde(default)]
    pub total_emails: u64,
    #[serde(default)]
    pub unread_emails: u64,
    #[serde(default)]
    pub total_threads: u64,
    #[serde(default)]
    pub unread_threads: u64,
    #[serde(default)]
    pub my_rights: Option<JmapMailboxRights>,
    #[serde(default = "default_true")]
    pub is_subscribed: bool,
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MailboxGetResponse {
    state: String,
    list: Vec<JmapMailbox>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MailboxSetResponse {
    #[serde(default)]
    created: Option<BTreeMap<String, serde_json::Value>>,
    #[serde(default)]
    destroyed: Option<Vec<String>>,
    #[serde(default)]
    not_created: Option<BTreeMap<String, SetError>>,
    #[serde(default)]
    not_updated: Option<BTreeMap<String, SetError>>,
    #[serde(default)]
    not_destroyed: Option<BTreeMap<String, SetError>>,
}

/// Maps an RFC 8621 mailbox `role` string into a canonical [`StandardContainerRole`].
#[must_use]
pub fn jmap_role_to_standard(role: Option<&str>) -> Option<StandardContainerRole> {
    match role?.trim().to_ascii_lowercase().as_str() {
        "inbox" => Some(StandardContainerRole::Inbox),
        "sent" => Some(StandardContainerRole::Sent),
        "drafts" => Some(StandardContainerRole::Drafts),
        "trash" => Some(StandardContainerRole::Trash),
        "junk" => Some(StandardContainerRole::Junk),
        "archive" => Some(StandardContainerRole::Archive),
        "important" => Some(StandardContainerRole::Important),
        "flagged" => Some(StandardContainerRole::Flagged),
        "all" => Some(StandardContainerRole::All),
        _ => None,
    }
}

/// Maps a canonical [`StandardContainerRole`] into an RFC 8621 mailbox `role` string.
#[must_use]
pub const fn standard_role_to_jmap(role: StandardContainerRole) -> Option<&'static str> {
    match role {
        StandardContainerRole::Inbox => Some("inbox"),
        StandardContainerRole::Sent => Some("sent"),
        StandardContainerRole::Drafts => Some("drafts"),
        StandardContainerRole::Trash => Some("trash"),
        StandardContainerRole::Junk => Some("junk"),
        StandardContainerRole::Archive => Some("archive"),
        StandardContainerRole::Important => Some("important"),
        StandardContainerRole::Flagged => Some("flagged"),
        StandardContainerRole::All => Some("all"),
        StandardContainerRole::CategoryPrimary
        | StandardContainerRole::CategorySocial
        | StandardContainerRole::CategoryPromotions
        | StandardContainerRole::CategoryUpdates
        | StandardContainerRole::CategoryForums => None,
    }
}

/// Deterministically derives a stable [`ContainerId`] for `(account_id, remote_mailbox_id)`.
#[must_use]
pub fn derive_container_id(account_id: AccountId, remote_mailbox_id: &str) -> ContainerId {
    let mut hasher = Sha256::new();
    hasher.update(b"corvus:jmap:mailbox:v1:");
    hasher.update(account_id.as_uuid().as_bytes());
    hasher.update(b":");
    hasher.update(remote_mailbox_id.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    ContainerId::from_uuid(Uuid::from_bytes(bytes))
}

/// Fetches all mailboxes via `Mailbox/get`, returning `(mailboxes, mailbox_state)`.
pub async fn fetch_mailboxes(
    client: &JmapClient,
    ctx: &DriverCtx,
) -> DriverResult<(Vec<JmapMailbox>, String)> {
    let (_session, account_id) = client.mail_session_and_account(ctx).await?;
    let call = Invocation::new(
        "Mailbox/get",
        serde_json::json!({
            "accountId": account_id,
            "ids": serde_json::Value::Null
        }),
        "mbx0",
    );
    let resp = client
        .call_batch(
            ctx,
            vec![CAPABILITY_CORE.to_owned(), CAPABILITY_MAIL.to_owned()],
            vec![call],
        )
        .await?;
    let parsed: MailboxGetResponse = resp.take_method_response("Mailbox/get", "mbx0")?;
    Ok((parsed.list, parsed.state))
}

/// Finds a remote mailbox ID matching an RFC 8621 `role` (e.g. `"drafts"`, `"sent"`, `"trash"`).
pub async fn find_mailbox_id_by_role(
    client: &JmapClient,
    ctx: &DriverCtx,
    role: &str,
) -> DriverResult<Option<String>> {
    let (mailboxes, _) = fetch_mailboxes(client, ctx).await?;
    Ok(mailboxes
        .into_iter()
        .find(|m| {
            m.role
                .as_deref()
                .is_some_and(|r| r.eq_ignore_ascii_case(role))
        })
        .map(|m| m.id))
}

/// Converts [`JmapMailbox`] records into canonical [`Container`] records with resolved
/// `parent_id` links and cycle-safe hierarchical `full_path` names.
#[must_use]
pub fn map_mailboxes_to_containers(
    account_id: AccountId,
    mailboxes: &[JmapMailbox],
) -> Vec<Container> {
    let by_id: HashMap<&str, &JmapMailbox> = mailboxes.iter().map(|m| (m.id.as_str(), m)).collect();

    mailboxes
        .iter()
        .map(|mbx| {
            let role = jmap_role_to_standard(mbx.role.as_deref());
            let kind = if role == Some(StandardContainerRole::All) {
                ContainerKind::Virtual
            } else {
                ContainerKind::Folder
            };
            let full_path = build_mailbox_path(mbx, &by_id);
            let parent_id = mbx
                .parent_id
                .as_deref()
                .map(|pid| derive_container_id(account_id, pid));
            Container {
                id: derive_container_id(account_id, &mbx.id),
                account_id,
                parent_id,
                name: mbx.name.clone(),
                full_path,
                kind,
                role,
                role_override: None,
                is_exclusive: false,
                is_selectable: mbx
                    .my_rights
                    .as_ref()
                    .is_none_or(|rights| rights.may_read_items),
                sync_enabled: mbx.is_subscribed,
                visible: mbx.is_subscribed,
                oldest_first: false,
                color: None,
                total_messages: mbx.total_emails,
                unread_messages: mbx.unread_emails,
            }
        })
        .collect()
}

fn build_mailbox_path(mbx: &JmapMailbox, by_id: &HashMap<&str, &JmapMailbox>) -> String {
    let mut parts = vec![mbx.name.as_str()];
    let mut visited = BTreeSet::new();
    visited.insert(mbx.id.as_str());
    let mut current_parent = mbx.parent_id.as_deref();

    while let Some(pid) = current_parent {
        if !visited.insert(pid) {
            break;
        }
        let Some(parent) = by_id.get(pid) else {
            break;
        };
        parts.push(parent.name.as_str());
        current_parent = parent.parent_id.as_deref();
    }
    parts.reverse();
    parts.join("/")
}

/// Lists all JMAP mailboxes mapped to canonical [`Container`]s.
pub async fn list_containers(client: &JmapClient, ctx: &DriverCtx) -> DriverResult<Vec<Container>> {
    let (mailboxes, _) = fetch_mailboxes(client, ctx).await?;
    Ok(map_mailboxes_to_containers(ctx.account_id, &mailboxes))
}

/// Creates a remote JMAP mailbox via `Mailbox/set { create }` and returns the resulting [`Container`].
pub async fn create_mailbox(
    client: &JmapClient,
    ctx: &DriverCtx,
    input: &ContainerCreateInput,
) -> DriverResult<Container> {
    if input.name.trim().is_empty() {
        return Err(DriverError::InvalidInput {
            detail: "JMAP mailbox name must not be empty".to_owned(),
        });
    }
    let (_session, account_id) = client.mail_session_and_account(ctx).await?;
    let mut create_obj = serde_json::Map::new();
    create_obj.insert("name".to_owned(), serde_json::json!(input.name));
    create_obj.insert(
        "parentId".to_owned(),
        input
            .parent_remote_id
            .as_deref()
            .map_or(serde_json::Value::Null, |id| serde_json::json!(id)),
    );
    if let Some(role) = input.role.and_then(standard_role_to_jmap) {
        create_obj.insert("role".to_owned(), serde_json::json!(role));
    }

    let call = Invocation::new(
        "Mailbox/set",
        serde_json::json!({
            "accountId": account_id,
            "create": {
                "mbx_new": serde_json::Value::Object(create_obj)
            }
        }),
        "mbx_create",
    );
    let resp = client
        .call_batch(
            ctx,
            vec![CAPABILITY_CORE.to_owned(), CAPABILITY_MAIL.to_owned()],
            vec![call],
        )
        .await?;
    let parsed: MailboxSetResponse = resp.take_method_response("Mailbox/set", "mbx_create")?;

    if let Some(err) = parsed.not_created.as_ref().and_then(|m| m.get("mbx_new")) {
        return Err(map_set_error("mailbox", &input.name, err));
    }

    let created_id = parsed
        .created
        .as_ref()
        .and_then(|m| m.get("mbx_new"))
        .and_then(|v| v.get("id"))
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| DriverError::Transient {
            detail: "JMAP Mailbox/set did not return created mailbox id".to_owned(),
        })?
        .to_owned();

    let (mailboxes, _) = fetch_mailboxes(client, ctx).await?;
    let containers = map_mailboxes_to_containers(ctx.account_id, &mailboxes);
    let target_id = derive_container_id(ctx.account_id, &created_id);
    containers
        .into_iter()
        .find(|c| c.id == target_id)
        .ok_or(DriverError::NotFound {
            resource: "mailbox",
            id: created_id,
        })
}

/// Updates an existing remote JMAP mailbox via `Mailbox/set { update }`.
pub async fn update_mailbox(
    client: &JmapClient,
    ctx: &DriverCtx,
    remote_id: &str,
    input: &ContainerUpdateInput,
) -> DriverResult<Container> {
    let (_session, account_id) = client.mail_session_and_account(ctx).await?;
    let mut patch = serde_json::Map::new();
    if let Some(ref name) = input.name {
        patch.insert("name".to_owned(), serde_json::json!(name));
    }
    if let Some(role_opt) = input.role_override {
        match role_opt.and_then(standard_role_to_jmap) {
            Some(r) => {
                patch.insert("role".to_owned(), serde_json::json!(r));
            }
            None => {
                patch.insert("role".to_owned(), serde_json::Value::Null);
            }
        }
    }
    if let Some(subscribed) = input.sync_enabled.or(input.visible) {
        patch.insert("isSubscribed".to_owned(), serde_json::json!(subscribed));
    }

    if !patch.is_empty() {
        let mut update_map = serde_json::Map::new();
        update_map.insert(remote_id.to_owned(), serde_json::Value::Object(patch));

        let call = Invocation::new(
            "Mailbox/set",
            serde_json::json!({
                "accountId": account_id,
                "update": serde_json::Value::Object(update_map)
            }),
            "mbx_upd",
        );
        let resp = client
            .call_batch(
                ctx,
                vec![CAPABILITY_CORE.to_owned(), CAPABILITY_MAIL.to_owned()],
                vec![call],
            )
            .await?;
        let parsed: MailboxSetResponse = resp.take_method_response("Mailbox/set", "mbx_upd")?;
        if let Some(err) = parsed.not_updated.as_ref().and_then(|m| m.get(remote_id)) {
            return Err(map_set_error("mailbox", remote_id, err));
        }
    }

    let (mailboxes, _) = fetch_mailboxes(client, ctx).await?;
    let containers = map_mailboxes_to_containers(ctx.account_id, &mailboxes);
    let target_id = derive_container_id(ctx.account_id, remote_id);
    containers
        .into_iter()
        .find(|c| c.id == target_id)
        .ok_or_else(|| DriverError::NotFound {
            resource: "mailbox",
            id: remote_id.to_owned(),
        })
}

/// Destroys a remote JMAP mailbox via `Mailbox/set { destroy }`.
pub async fn delete_mailbox(
    client: &JmapClient,
    ctx: &DriverCtx,
    remote_id: &str,
) -> DriverResult<()> {
    let (_session, account_id) = client.mail_session_and_account(ctx).await?;
    let call = Invocation::new(
        "Mailbox/set",
        serde_json::json!({
            "accountId": account_id,
            "destroy": [remote_id],
            "onDestroyRemoveEmails": false
        }),
        "mbx_del",
    );
    let resp = client
        .call_batch(
            ctx,
            vec![CAPABILITY_CORE.to_owned(), CAPABILITY_MAIL.to_owned()],
            vec![call],
        )
        .await?;
    let parsed: MailboxSetResponse = resp.take_method_response("Mailbox/set", "mbx_del")?;
    if let Some(err) = parsed.not_destroyed.as_ref().and_then(|m| m.get(remote_id)) {
        return Err(map_set_error("mailbox", remote_id, err));
    }
    let was_destroyed = parsed
        .destroyed
        .as_ref()
        .is_some_and(|ids| ids.iter().any(|id| id == remote_id));
    if !was_destroyed {
        return Err(DriverError::NotFound {
            resource: "mailbox",
            id: remote_id.to_owned(),
        });
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn maps_all_rfc8621_roles_and_hierarchy_paths() {
        assert_eq!(
            jmap_role_to_standard(Some("inbox")),
            Some(StandardContainerRole::Inbox)
        );
        assert_eq!(
            jmap_role_to_standard(Some("sent")),
            Some(StandardContainerRole::Sent)
        );
        assert_eq!(
            jmap_role_to_standard(Some("drafts")),
            Some(StandardContainerRole::Drafts)
        );
        assert_eq!(
            jmap_role_to_standard(Some("trash")),
            Some(StandardContainerRole::Trash)
        );
        assert_eq!(
            jmap_role_to_standard(Some("junk")),
            Some(StandardContainerRole::Junk)
        );
        assert_eq!(
            jmap_role_to_standard(Some("archive")),
            Some(StandardContainerRole::Archive)
        );
        assert_eq!(
            jmap_role_to_standard(Some("important")),
            Some(StandardContainerRole::Important)
        );
        assert_eq!(
            jmap_role_to_standard(Some("flagged")),
            Some(StandardContainerRole::Flagged)
        );

        let acc = AccountId::new_v7();
        let mailboxes = vec![
            JmapMailbox {
                id: "m1".to_owned(),
                name: "Work".to_owned(),
                parent_id: None,
                role: None,
                sort_order: 1,
                total_emails: 10,
                unread_emails: 2,
                total_threads: 5,
                unread_threads: 1,
                my_rights: None,
                is_subscribed: true,
            },
            JmapMailbox {
                id: "m2".to_owned(),
                name: "Projects".to_owned(),
                parent_id: Some("m1".to_owned()),
                role: None,
                sort_order: 2,
                total_emails: 4,
                unread_emails: 1,
                total_threads: 2,
                unread_threads: 1,
                my_rights: None,
                is_subscribed: true,
            },
        ];
        let containers = map_mailboxes_to_containers(acc, &mailboxes);
        assert_eq!(containers[0].full_path, "Work");
        assert_eq!(containers[1].full_path, "Work/Projects");
        assert_eq!(containers[1].parent_id, Some(containers[0].id));
    }
}
