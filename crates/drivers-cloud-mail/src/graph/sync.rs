//! Microsoft Graph folder hierarchy sync, well-known folder role mapping,
//! per-folder delta sync (`mailFolders/{id}/messages/delta`) with `@odata.nextLink` /
//! `@odata.deltaLink` persistence and loop termination guards, `@removed` tombstones,
//! `410 Gone` / `syncStateNotFound` full-resync recovery, and raw MIME (`$value`) /
//! attachment streaming.

use std::collections::{BTreeMap, HashMap, HashSet};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use core_model::{AccountId, Container, ContainerKind, StandardContainerRole};
use engine::{
    BoxAsyncRead, ContainerCreateInput, ContainerUpdateInput, DriverCtx, DriverError, DriverResult,
    SyncBatch,
};
use reqwest::Method;
use runtime_net::TokenRefreshBackend;
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

use crate::common::{
    bytes_to_async_read, deterministic_container_id, encode_path_segment, require_non_empty_segment,
};
use crate::graph::client::{GraphClient, GraphRequestOptions, GraphRequestOutcome};

const GRAPH_CONTAINER_NAMESPACE: &str = "ms-graph-folder";

/// Persisted cursor state for a single Microsoft Graph mail folder.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphFolderCursor {
    /// Persisted `@odata.deltaLink` used for incremental change pulls.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delta_link: Option<String>,
    /// In-progress `@odata.nextLink` when a folder's delta enumeration spans multiple calls.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_link: Option<String>,
}

/// Multi-folder Graph delta sync checkpoint serialized into `SyncCheckpoint.cursor`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphDeltaCheckpoint {
    /// Per-folder persisted `@odata.deltaLink` / `@odata.nextLink` map keyed by folder remote ID.
    #[serde(default)]
    pub folders: BTreeMap<String, GraphFolderCursor>,
    /// Count of `410 Gone` / `syncStateNotFound` full resync recoveries observed.
    #[serde(default)]
    pub resync_recoveries: u64,
}

impl GraphDeltaCheckpoint {
    /// Parses a JSON-encoded [`GraphDeltaCheckpoint`] from `SyncCheckpoint.cursor`.
    pub fn parse(raw: &str) -> DriverResult<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(Self::default());
        }
        serde_json::from_str(trimmed).map_err(|err| DriverError::InvalidInput {
            detail: format!("invalid Microsoft Graph delta checkpoint JSON: {err}"),
        })
    }

    /// Serializes this checkpoint into compact JSON for persistence in `SyncCheckpoint`.
    pub fn encode(&self) -> DriverResult<String> {
        serde_json::to_string(self).map_err(|err| DriverError::InvalidInput {
            detail: format!("failed to encode Microsoft Graph delta checkpoint: {err}"),
        })
    }
}

/// Structured result of syncing one Graph folder's delta stream to completion.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GraphDeltaPage {
    pub folder_id: String,
    pub upserted_ids: Vec<String>,
    pub removed_ids: Vec<String>,
    pub next_cursor: GraphFolderCursor,
    pub recovered_from_410: bool,
}

/// Structured Graph message metadata returned by [`GraphMailDriver::fetch_message_metadata`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphMessageMetadata {
    pub id: String,
    #[serde(rename = "conversationId", default)]
    pub conversation_id: Option<String>,
    #[serde(rename = "parentFolderId", default)]
    pub parent_folder_id: Option<String>,
    #[serde(rename = "internetMessageId", default)]
    pub internet_message_id: Option<String>,
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(rename = "isRead", default)]
    pub is_read: Option<bool>,
    #[serde(rename = "hasAttachments", default)]
    pub has_attachments: Option<bool>,
    #[serde(default)]
    pub flag: Option<GraphFollowupFlag>,
}

/// Microsoft Graph `followupFlag` structure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphFollowupFlag {
    #[serde(rename = "flagStatus", default)]
    pub flag_status: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct GraphMailFolder {
    id: String,
    #[serde(rename = "displayName")]
    display_name: String,
    #[serde(rename = "parentFolderId", default)]
    parent_folder_id: Option<String>,
    #[serde(rename = "childFolderCount", default)]
    child_folder_count: u32,
    #[serde(rename = "unreadItemCount", default)]
    unread_item_count: u64,
    #[serde(rename = "totalItemCount", default)]
    total_item_count: u64,
    #[serde(rename = "isHidden", default)]
    is_hidden: Option<bool>,
    #[serde(rename = "wellKnownName", default)]
    well_known_name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GraphFolderListResponse {
    #[serde(default)]
    value: Vec<GraphMailFolder>,
    #[serde(rename = "@odata.nextLink", default)]
    next_link: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GraphDeltaItem {
    id: String,
    #[serde(rename = "@removed", default)]
    removed: Option<GraphRemovedInfo>,
}

#[derive(Debug, Deserialize)]
struct GraphRemovedInfo {
    #[allow(dead_code)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GraphDeltaResponse {
    #[serde(default)]
    value: Vec<GraphDeltaItem>,
    #[serde(rename = "@odata.nextLink", default)]
    next_link: Option<String>,
    #[serde(rename = "@odata.deltaLink", default)]
    delta_link: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GraphAttachmentJson {
    #[serde(rename = "contentBytes", default)]
    content_bytes: Option<String>,
}

/// Maps a Microsoft Graph well-known folder name (or display name fallback) to
/// [`StandardContainerRole`].
#[must_use]
pub fn map_graph_well_known_role(
    well_known_name: Option<&str>,
    display_name: &str,
) -> Option<StandardContainerRole> {
    let key = well_known_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| display_name.trim());
    match key.to_ascii_lowercase().as_str() {
        "inbox" => Some(StandardContainerRole::Inbox),
        "sentitems" | "sent items" => Some(StandardContainerRole::Sent),
        "drafts" => Some(StandardContainerRole::Drafts),
        "deleteditems" | "deleted items" | "trash" => Some(StandardContainerRole::Trash),
        "junkemail" | "junk email" | "spam" => Some(StandardContainerRole::Junk),
        "archive" => Some(StandardContainerRole::Archive),
        _ => None,
    }
}

/// Synchronizes the full Microsoft Graph mail folder hierarchy (top-level + recursive
/// `childFolders`) for either `/me` or `/users/{shared_mailbox}`.
pub async fn sync_containers<B: TokenRefreshBackend>(
    client: &GraphClient<B>,
    ctx: &DriverCtx,
) -> DriverResult<Vec<Container>> {
    let raw_folders = fetch_all_folders_recursive(client, ctx).await?;

    let mut by_id: HashMap<String, &GraphMailFolder> = HashMap::with_capacity(raw_folders.len());
    for folder in &raw_folders {
        by_id.insert(folder.id.clone(), folder);
    }

    let mut containers = Vec::with_capacity(raw_folders.len());
    for folder in &raw_folders {
        containers.push(folder_to_container(ctx.account_id, folder, &by_id));
    }
    Ok(containers)
}

async fn fetch_all_folders_recursive<B: TokenRefreshBackend>(
    client: &GraphClient<B>,
    ctx: &DriverCtx,
) -> DriverResult<Vec<GraphMailFolder>> {
    let initial_url = client.mailbox_url("mailFolders", &[("$top", "100")])?;
    let initial = fetch_folder_pages(client, ctx, initial_url).await?;

    let mut seen_ids: HashSet<String> = HashSet::with_capacity(initial.len());
    let mut all = Vec::with_capacity(initial.len());
    for folder in initial {
        let id = folder.id.trim();
        if !id.is_empty() && id != "." && id != ".." && seen_ids.insert(folder.id.clone()) {
            all.push(folder);
        }
    }

    // Breadth-first traversal for nested childFolders with cycle protection via `seen_ids`.
    let mut cursor = 0usize;
    while cursor < all.len() {
        let folder_id = all[cursor].id.clone();
        let child_count = all[cursor].child_folder_count;
        cursor = cursor.saturating_add(1);

        if child_count > 0 {
            let child_path = format!(
                "mailFolders/{}/childFolders",
                encode_path_segment(&folder_id)
            );
            let child_url = client.mailbox_url(&child_path, &[("$top", "100")])?;
            let children = fetch_folder_pages(client, ctx, child_url).await?;
            for child in children {
                let cid = child.id.trim();
                if !cid.is_empty() && cid != "." && cid != ".." && seen_ids.insert(child.id.clone())
                {
                    all.push(child);
                }
            }
        }
    }

    Ok(all)
}

async fn fetch_folder_pages<B: TokenRefreshBackend>(
    client: &GraphClient<B>,
    ctx: &DriverCtx,
    first_url: url::Url,
) -> DriverResult<Vec<GraphMailFolder>> {
    let max_pages = client.config().max_pagination_pages;
    let mut out = Vec::new();
    let mut current_url = first_url;
    let mut visited_urls: HashSet<String> = HashSet::from([current_url.as_str().to_owned()]);
    let mut pages_fetched = 0usize;
    let opts = GraphRequestOptions::default();

    loop {
        if pages_fetched >= max_pages {
            return Err(DriverError::Transient {
                detail: format!(
                    "Graph mailFolders pagination exceeded maximum page limit ({max_pages})"
                ),
            });
        }
        pages_fetched = pages_fetched.saturating_add(1);

        let page: GraphFolderListResponse = client
            .request_json(
                ctx,
                Method::GET,
                &current_url,
                None,
                &opts,
                "mail_folder",
                "list",
            )
            .await?;
        out.extend(page.value);
        match page
            .next_link
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(next) => {
                let next_url = client.parse_odata_link(next)?;
                if !visited_urls.insert(next_url.as_str().to_owned()) {
                    return Err(DriverError::Transient {
                        detail: format!(
                            "Graph mailFolders pagination cycle detected on @odata.nextLink '{next_url}'"
                        ),
                    });
                }
                current_url = next_url;
            }
            None => break,
        }
    }

    Ok(out)
}

fn folder_to_container(
    account_id: AccountId,
    folder: &GraphMailFolder,
    by_id: &HashMap<String, &GraphMailFolder>,
) -> Container {
    let parent_id = folder
        .parent_folder_id
        .as_deref()
        .filter(|pid| by_id.contains_key(*pid))
        .map(|pid| deterministic_container_id(GRAPH_CONTAINER_NAMESPACE, account_id, pid));

    let full_path = build_folder_path(folder, by_id);
    let visible = !folder.is_hidden.unwrap_or(false);

    Container {
        id: deterministic_container_id(GRAPH_CONTAINER_NAMESPACE, account_id, &folder.id),
        account_id,
        parent_id,
        name: folder.display_name.clone(),
        full_path,
        kind: ContainerKind::Folder,
        role: map_graph_well_known_role(folder.well_known_name.as_deref(), &folder.display_name),
        role_override: None,
        is_exclusive: true,
        is_selectable: true,
        sync_enabled: true,
        visible,
        oldest_first: false,
        color: None,
        total_messages: folder.total_item_count,
        unread_messages: folder.unread_item_count,
    }
}

fn build_folder_path(
    folder: &GraphMailFolder,
    by_id: &HashMap<String, &GraphMailFolder>,
) -> String {
    let mut segments = vec![folder.display_name.as_str()];
    let mut current = folder.parent_folder_id.as_deref();
    // Cap depth at 32 to protect against hypothetical upstream parent cycles.
    for _ in 0..32 {
        let Some(pid) = current else {
            break;
        };
        let Some(parent) = by_id.get(pid) else {
            break;
        };
        segments.push(parent.display_name.as_str());
        current = parent.parent_folder_id.as_deref();
    }
    segments.reverse();
    segments.join("/")
}

/// Creates a top-level or nested child Microsoft Graph mail folder.
pub async fn create_container<B: TokenRefreshBackend>(
    client: &GraphClient<B>,
    ctx: &DriverCtx,
    input: &ContainerCreateInput,
) -> DriverResult<Container> {
    let trimmed =
        require_non_empty_segment("Microsoft Graph mail folder displayName", &input.name)?;

    let path = match &input.parent_remote_id {
        Some(parent) if !parent.trim().is_empty() => {
            let parent_id = require_non_empty_segment("Microsoft Graph parent folder", parent)?;
            format!(
                "mailFolders/{}/childFolders",
                encode_path_segment(parent_id)
            )
        }
        _ => "mailFolders".to_owned(),
    };
    let url = client.mailbox_url(&path, &[])?;
    let body = serde_json::to_vec(&serde_json::json!({
        "displayName": trimmed,
    }))
    .map_err(|err| DriverError::InvalidInput {
        detail: format!("failed to serialize Graph folder creation payload: {err}"),
    })?;

    let opts = GraphRequestOptions {
        content_type: Some("application/json"),
        ..GraphRequestOptions::default()
    };
    let created: GraphMailFolder = client
        .request_json(
            ctx,
            Method::POST,
            &url,
            Some(Bytes::from(body)),
            &opts,
            "mail_folder",
            trimmed,
        )
        .await?;

    let mut by_id = HashMap::new();
    by_id.insert(created.id.clone(), &created);
    Ok(folder_to_container(ctx.account_id, &created, &by_id))
}

/// Updates an existing Microsoft Graph mail folder (`PATCH /mailFolders/{id}`).
pub async fn update_container<B: TokenRefreshBackend>(
    client: &GraphClient<B>,
    ctx: &DriverCtx,
    remote_id: &str,
    input: &ContainerUpdateInput,
) -> DriverResult<Container> {
    let folder_id = require_non_empty_segment("Microsoft Graph mail folder", remote_id)?;
    let mut patch = serde_json::Map::new();
    if let Some(name) = &input.name {
        let trimmed = require_non_empty_segment("Microsoft Graph mail folder displayName", name)?;
        patch.insert(
            "displayName".to_owned(),
            serde_json::Value::String(trimmed.to_owned()),
        );
    }

    let path = format!("mailFolders/{}", encode_path_segment(folder_id));
    let url = client.mailbox_url(&path, &[])?;
    let body = serde_json::to_vec(&serde_json::Value::Object(patch)).map_err(|err| {
        DriverError::InvalidInput {
            detail: format!("failed to serialize Graph folder update payload: {err}"),
        }
    })?;

    let opts = GraphRequestOptions {
        content_type: Some("application/json"),
        ..GraphRequestOptions::default()
    };
    let updated: GraphMailFolder = client
        .request_json(
            ctx,
            Method::PATCH,
            &url,
            Some(Bytes::from(body)),
            &opts,
            "mail_folder",
            folder_id,
        )
        .await?;

    let mut by_id = HashMap::new();
    by_id.insert(updated.id.clone(), &updated);
    Ok(folder_to_container(ctx.account_id, &updated, &by_id))
}

/// Deletes a Microsoft Graph mail folder (`DELETE /mailFolders/{id}`).
pub async fn delete_container<B: TokenRefreshBackend>(
    client: &GraphClient<B>,
    ctx: &DriverCtx,
    remote_id: &str,
) -> DriverResult<()> {
    let folder_id = require_non_empty_segment("Microsoft Graph mail folder", remote_id)?;
    let path = format!("mailFolders/{}", encode_path_segment(folder_id));
    let url = client.mailbox_url(&path, &[])?;
    let opts = GraphRequestOptions::default();
    client
        .request_empty(
            ctx,
            Method::DELETE,
            &url,
            None,
            &opts,
            "mail_folder",
            folder_id,
        )
        .await
}

/// Synchronizes all mail folders via `mailFolders/{id}/messages/delta`, following
/// `@odata.nextLink` -> `@odata.deltaLink`, persisting per-folder `@odata.deltaLink`
/// in [`GraphDeltaCheckpoint`], handling `@removed` tombstones, and recovering
/// gracefully from `410 Gone` / `syncStateNotFound`.
pub async fn sync_delta<B: TokenRefreshBackend>(
    client: &GraphClient<B>,
    ctx: &DriverCtx,
    checkpoint: Option<&str>,
) -> DriverResult<SyncBatch> {
    let mut state = match checkpoint {
        Some(raw) if !raw.trim().is_empty() => GraphDeltaCheckpoint::parse(raw)?,
        _ => GraphDeltaCheckpoint::default(),
    };

    let folder_ids: Vec<String> = if state.folders.is_empty() {
        let folders = fetch_all_folders_recursive(client, ctx).await?;
        folders.into_iter().map(|f| f.id).collect()
    } else {
        state.folders.keys().cloned().collect()
    };

    let mut total_upserted = 0usize;
    let mut total_deleted = 0usize;

    for folder_id in folder_ids {
        let existing_cursor = state.folders.get(&folder_id).cloned();
        let page =
            sync_single_folder_delta(client, ctx, &folder_id, existing_cursor.as_ref()).await?;

        total_upserted = total_upserted.saturating_add(page.upserted_ids.len());
        total_deleted = total_deleted.saturating_add(page.removed_ids.len());
        if page.recovered_from_410 {
            state.resync_recoveries = state.resync_recoveries.saturating_add(1);
        }
        state.folders.insert(folder_id, page.next_cursor);
    }

    Ok(SyncBatch {
        next_checkpoint: Some(state.encode()?),
        has_more: false,
        upserted_count: total_upserted,
        deleted_count: total_deleted,
    })
}

/// Executes a complete delta sync pass for a single Graph folder (`@odata.nextLink` ->
/// `@odata.deltaLink`), enforcing cycle/page-limit guards and origin validation on both
/// `@odata.nextLink` and `@odata.deltaLink`, and transparently restarting a fresh full
/// folder delta on `410 Gone` or `syncStateNotFound`.
pub async fn sync_single_folder_delta<B: TokenRefreshBackend>(
    client: &GraphClient<B>,
    ctx: &DriverCtx,
    folder_remote_id: &str,
    existing_cursor: Option<&GraphFolderCursor>,
) -> DriverResult<GraphDeltaPage> {
    let folder_id = require_non_empty_segment("Microsoft Graph mail folder", folder_remote_id)?;
    let fresh_url = client.mailbox_url(
        &format!(
            "mailFolders/{}/messages/delta",
            encode_path_segment(folder_id)
        ),
        &[],
    )?;

    let mut current_url = match existing_cursor
        .and_then(|c| c.next_link.as_deref().or(c.delta_link.as_deref()))
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(link) => client.parse_odata_link(link)?,
        None => fresh_url.clone(),
    };

    let max_pages = client.config().max_pagination_pages;
    let mut visited_urls: HashSet<String> = HashSet::from([current_url.as_str().to_owned()]);
    let mut pages_fetched = 0usize;
    let mut net_items: BTreeMap<String, bool> = BTreeMap::new();
    let mut recovered_from_410 = false;
    let mut retried_full_resync = false;

    loop {
        if pages_fetched >= max_pages {
            return Err(DriverError::Transient {
                detail: format!(
                    "Graph delta sync for folder '{folder_id}' exceeded maximum page limit ({max_pages})"
                ),
            });
        }
        pages_fetched = pages_fetched.saturating_add(1);

        match client
            .request_delta_json::<GraphDeltaResponse>(ctx, &current_url, folder_id)
            .await?
        {
            GraphRequestOutcome::Ok(page) => {
                for item in page.value {
                    let id = item.id.trim();
                    if id.is_empty() {
                        continue;
                    }
                    net_items.insert(id.to_owned(), item.removed.is_some());
                }
                if let Some(next_link) = page
                    .next_link
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let next_url = client.parse_odata_link(next_link)?;
                    if !visited_urls.insert(next_url.as_str().to_owned()) {
                        return Err(DriverError::Transient {
                            detail: format!(
                                "Graph delta pagination cycle detected on @odata.nextLink '{next_url}' for folder '{folder_id}'"
                            ),
                        });
                    }
                    current_url = next_url;
                } else {
                    let validated_delta_link = match page
                        .delta_link
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        Some(dl) => Some(client.parse_odata_link(dl)?.into()),
                        None => None,
                    };

                    let mut upserted_ids = Vec::new();
                    let mut removed_ids = Vec::new();
                    for (id, is_removed) in net_items {
                        if is_removed {
                            removed_ids.push(id);
                        } else {
                            upserted_ids.push(id);
                        }
                    }

                    debug!(
                        folder_id = %folder_id,
                        upserted = upserted_ids.len(),
                        removed = removed_ids.len(),
                        recovered_from_410,
                        "completed Graph folder delta pass"
                    );
                    return Ok(GraphDeltaPage {
                        folder_id: folder_id.to_owned(),
                        upserted_ids,
                        removed_ids,
                        next_cursor: GraphFolderCursor {
                            delta_link: validated_delta_link,
                            next_link: None,
                        },
                        recovered_from_410,
                    });
                }
            }
            GraphRequestOutcome::DeltaSyncExpired { detail } if !retried_full_resync => {
                warn!(
                    folder_id = %folder_id,
                    %detail,
                    "Graph delta token expired (410 Gone / syncStateNotFound); restarting full folder resync"
                );
                retried_full_resync = true;
                recovered_from_410 = true;
                net_items.clear();
                pages_fetched = 0;
                current_url = fresh_url.clone();
                visited_urls.clear();
                visited_urls.insert(current_url.as_str().to_owned());
            }
            GraphRequestOutcome::DeltaSyncExpired { detail } => {
                return Err(DriverError::PreconditionFailed {
                    detail: format!(
                        "Graph delta resync failed repeatedly for folder '{folder_id}': {detail}"
                    ),
                });
            }
        }
    }
}

/// Fetches raw RFC 5322 MIME bytes via `GET {prefix}/messages/{id}/$value`.
pub async fn fetch_raw_message<B: TokenRefreshBackend>(
    client: &GraphClient<B>,
    ctx: &DriverCtx,
    remote_id: &str,
) -> DriverResult<Bytes> {
    let msg_id = require_non_empty_segment("Microsoft Graph message", remote_id)?;
    let path = format!("messages/{}/$value", encode_path_segment(msg_id));
    let url = client.mailbox_url(&path, &[])?;
    let opts = GraphRequestOptions::default();
    client
        .request_bytes(ctx, Method::GET, &url, None, &opts, "message", msg_id)
        .await
}

/// Fetches structured metadata for a single Graph message (`$select` core fields).
pub async fn fetch_message_metadata<B: TokenRefreshBackend>(
    client: &GraphClient<B>,
    ctx: &DriverCtx,
    remote_id: &str,
) -> DriverResult<GraphMessageMetadata> {
    let msg_id = require_non_empty_segment("Microsoft Graph message", remote_id)?;
    let path = format!("messages/{}", encode_path_segment(msg_id));
    let url = client.mailbox_url(
        &path,
        &[(
            "$select",
            "id,conversationId,parentFolderId,internetMessageId,subject,isRead,hasAttachments,flag",
        )],
    )?;
    let opts = GraphRequestOptions::default();
    client
        .request_json(ctx, Method::GET, &url, None, &opts, "message", msg_id)
        .await
}

/// Fetches a Graph attachment via `GET {prefix}/messages/{msg}/attachments/{part}/$value`,
/// falling back cleanly to JSON `contentBytes` decoding if the server returns an attachment JSON.
pub async fn fetch_attachment_stream<B: TokenRefreshBackend>(
    client: &GraphClient<B>,
    ctx: &DriverCtx,
    remote_message_id: &str,
    part_id: &str,
) -> DriverResult<BoxAsyncRead> {
    let msg_id = require_non_empty_segment("Microsoft Graph message", remote_message_id)?;
    let att_id = require_non_empty_segment("Microsoft Graph attachment", part_id)?;
    let path = format!(
        "messages/{}/attachments/{}/$value",
        encode_path_segment(msg_id),
        encode_path_segment(att_id)
    );
    let url = client.mailbox_url(&path, &[])?;
    let opts = GraphRequestOptions::default();
    let bytes = client
        .request_bytes(ctx, Method::GET, &url, None, &opts, "attachment", att_id)
        .await?;

    // If a server responds with Graph JSON containing base64 `contentBytes`, decode it.
    if bytes.first() == Some(&b'{')
        && let Ok(parsed) = serde_json::from_slice::<GraphAttachmentJson>(&bytes)
        && let Some(b64) = parsed.content_bytes
    {
        let decoded = BASE64_STANDARD
            .decode(b64.trim())
            .map_err(|err| DriverError::Transient {
                detail: format!("failed decoding Graph attachment contentBytes: {err}"),
            })?;
        return Ok(bytes_to_async_read(Bytes::from(decoded)));
    }

    Ok(bytes_to_async_read(bytes))
}
