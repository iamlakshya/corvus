//! Gmail label-first container sync, incremental `history.list` delta sync with
//! draft-churn coalescing, `404` expired-history & vanished-message reconciliation,
//! and raw MIME / attachment retrieval.

use std::collections::{HashMap, HashSet};

use base64::Engine;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use bytes::Bytes;
use core_model::{
    AccountId, Container, ContainerId, ContainerKind, StandardContainerRole, ThreadId,
};
use engine::{
    BoxAsyncRead, ContainerCreateInput, ContainerUpdateInput, DriverCtx, DriverError, DriverResult,
    SyncBatch,
};
use reqwest::Method;
use runtime_net::TokenRefreshBackend;
use serde::Deserialize;
use tracing::{debug, warn};

use crate::common::{
    bytes_to_async_read, deterministic_container_id, encode_path_segment, require_non_empty_segment,
};
use crate::gmail::ingest::MessageFetchOutcome;
use crate::gmail::{GmailClient, GmailQuotaCost, GmailRequest};

pub use super::history::{
    CoalescedHistoryDelta, GmailHistoryLabelEvent, GmailHistoryMessageEvent, GmailHistoryRecord,
    GmailMessageRef, GmailSyncCursor, GmailSyncMode, coalesce_history_records,
};

pub(crate) const GMAIL_CONTAINER_NAMESPACE: &str = "gmail-label";

/// Gmail `users.getProfile` response (`GET /gmail/v1/users/{userId}/profile`).
#[derive(Debug, Clone, Deserialize)]
pub struct GmailUserProfile {
    #[serde(rename = "emailAddress", default)]
    pub email_address: String,
    #[serde(rename = "messagesTotal", default)]
    pub messages_total: u64,
    #[serde(rename = "threadsTotal", default)]
    pub threads_total: u64,
    #[serde(rename = "historyId")]
    pub history_id: String,
}

/// Fetches the authenticated Gmail profile (`users.getProfile`, 1 quota unit).
pub async fn fetch_profile<B: TokenRefreshBackend>(
    client: &GmailClient<B>,
    ctx: &DriverCtx,
) -> DriverResult<GmailUserProfile> {
    let url = client.user_url("profile", &[])?;
    client
        .request_json(
            ctx,
            GmailRequest::new(
                Method::GET,
                &url,
                GmailQuotaCost::USERS_GET_PROFILE,
                "profile",
                &client.config().user_id,
            ),
        )
        .await
}

#[derive(Debug, Deserialize)]
struct GmailLabelsListResponse {
    #[serde(default)]
    labels: Vec<GmailLabelResource>,
}

#[derive(Debug, Clone, Deserialize)]
struct GmailLabelResource {
    id: String,
    name: String,
    #[serde(rename = "type", default)]
    label_type: Option<String>,
    #[serde(rename = "labelListVisibility", default)]
    label_list_visibility: Option<String>,
    #[serde(rename = "messagesTotal", default)]
    messages_total: Option<u64>,
    #[serde(rename = "messagesUnread", default)]
    messages_unread: Option<u64>,
    #[serde(default)]
    color: Option<GmailLabelColor>,
}

#[derive(Debug, Clone, Deserialize)]
struct GmailLabelColor {
    #[serde(rename = "backgroundColor", default)]
    background_color: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GmailMessageListResponse {
    #[serde(default)]
    messages: Vec<GmailMessageRef>,
    #[serde(rename = "nextPageToken", default)]
    next_page_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GmailHistoryListResponse {
    #[serde(default)]
    history: Vec<GmailHistoryRecord>,
    #[serde(rename = "nextPageToken", default)]
    next_page_token: Option<String>,
    #[serde(rename = "historyId", default)]
    history_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GmailRawMessageResponse {
    #[serde(default)]
    raw: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GmailAttachmentResponse {
    #[serde(default)]
    data: Option<String>,
}

/// Maps a Gmail system label ID to its canonical [`StandardContainerRole`].
#[must_use]
pub fn map_gmail_system_role(label_id: &str) -> Option<StandardContainerRole> {
    match label_id {
        "INBOX" => Some(StandardContainerRole::Inbox),
        "SENT" => Some(StandardContainerRole::Sent),
        "DRAFT" => Some(StandardContainerRole::Drafts),
        "TRASH" => Some(StandardContainerRole::Trash),
        "SPAM" => Some(StandardContainerRole::Junk),
        "STARRED" => Some(StandardContainerRole::Flagged),
        "IMPORTANT" => Some(StandardContainerRole::Important),
        "CATEGORY_PERSONAL" => Some(StandardContainerRole::CategoryPrimary),
        "CATEGORY_SOCIAL" => Some(StandardContainerRole::CategorySocial),
        "CATEGORY_PROMOTIONS" => Some(StandardContainerRole::CategoryPromotions),
        "CATEGORY_UPDATES" => Some(StandardContainerRole::CategoryUpdates),
        "CATEGORY_FORUMS" => Some(StandardContainerRole::CategoryForums),
        _ => None,
    }
}

fn label_to_container(
    account_id: AccountId,
    label: &GmailLabelResource,
    path_to_id: &HashMap<String, ContainerId>,
) -> Container {
    let is_system = label
        .label_type
        .as_deref()
        .is_some_and(|t| t.eq_ignore_ascii_case("system"));

    let full_path = label.name.clone();
    let (parent_id, display_name) =
        if !is_system && let Some((parent_path, leaf)) = full_path.rsplit_once('/') {
            (path_to_id.get(parent_path).copied(), leaf.to_owned())
        } else {
            (None, full_path.clone())
        };

    let visible = !matches!(label.label_list_visibility.as_deref(), Some("labelHide"));

    Container {
        id: deterministic_container_id(GMAIL_CONTAINER_NAMESPACE, account_id, &label.id),
        account_id,
        parent_id,
        name: display_name,
        full_path,
        kind: ContainerKind::Label,
        role: map_gmail_system_role(&label.id),
        role_override: None,
        is_exclusive: false,
        is_selectable: true,
        sync_enabled: true,
        visible,
        oldest_first: false,
        color: label
            .color
            .as_ref()
            .and_then(|c| c.background_color.clone()),
        total_messages: label.messages_total.unwrap_or(0),
        unread_messages: label.messages_unread.unwrap_or(0),
    }
}

/// Synchronizes all Gmail system and user labels (`labels.list`, 1 quota unit)
/// and returns `(remote_label_id, Container)` pairs.
pub async fn sync_containers_with_remote_ids<B: TokenRefreshBackend>(
    client: &GmailClient<B>,
    ctx: &DriverCtx,
) -> DriverResult<Vec<(String, Container)>> {
    let url = client.user_url("labels", &[])?;
    let resp: GmailLabelsListResponse = client
        .request_json(
            ctx,
            GmailRequest::new(
                Method::GET,
                &url,
                GmailQuotaCost::LABELS_LIST,
                "label",
                "list",
            ),
        )
        .await?;

    let mut path_to_id = HashMap::with_capacity(resp.labels.len());
    for label in &resp.labels {
        let id = deterministic_container_id(GMAIL_CONTAINER_NAMESPACE, ctx.account_id, &label.id);
        path_to_id.insert(label.name.clone(), id);
    }

    Ok(resp
        .labels
        .iter()
        .map(|label| {
            (
                label.id.clone(),
                label_to_container(ctx.account_id, label, &path_to_id),
            )
        })
        .collect())
}

/// Synchronizes all Gmail system and user labels (`labels.list`, 1 quota unit).
pub async fn sync_containers<B: TokenRefreshBackend>(
    client: &GmailClient<B>,
    ctx: &DriverCtx,
) -> DriverResult<Vec<Container>> {
    Ok(sync_containers_with_remote_ids(client, ctx)
        .await?
        .into_iter()
        .map(|(_, c)| c)
        .collect())
}

/// Creates a new Gmail user label (`labels.create`, 5 quota units).
pub async fn create_container<B: TokenRefreshBackend>(
    client: &GmailClient<B>,
    ctx: &DriverCtx,
    input: &ContainerCreateInput,
) -> DriverResult<Container> {
    let trimmed = require_non_empty_segment("Gmail label name", &input.name)?;

    let full_name = match &input.parent_remote_id {
        Some(parent) if !parent.trim().is_empty() => format!("{}/{trimmed}", parent.trim()),
        _ => trimmed.to_owned(),
    };

    let mut body = serde_json::json!({
        "name": full_name,
        "labelListVisibility": "labelShow",
        "messageListVisibility": "show",
    });
    if let Some(bg) = &input.color {
        body["color"] = serde_json::json!({
            "backgroundColor": bg,
            "textColor": "#000000",
        });
    }

    let url = client.user_url("labels", &[])?;
    let created: GmailLabelResource = client
        .request_json(
            ctx,
            GmailRequest::new(
                Method::POST,
                &url,
                GmailQuotaCost::LABELS_CREATE,
                "label",
                &full_name,
            )
            .with_json(&body),
        )
        .await?;

    Ok(label_to_container(
        ctx.account_id,
        &created,
        &HashMap::new(),
    ))
}

/// Updates an existing Gmail user label (`labels.patch`, 5 quota units).
///
/// Surfaces [`DriverError::NotFound`] cleanly when the remote label has been deleted (`404`)
/// so callers can reconcile stale label locators without failing the account.
pub async fn update_container<B: TokenRefreshBackend>(
    client: &GmailClient<B>,
    ctx: &DriverCtx,
    remote_id: &str,
    input: &ContainerUpdateInput,
) -> DriverResult<Container> {
    let label_id = require_non_empty_segment("Gmail label", remote_id)?;
    let mut patch = serde_json::Map::new();
    if let Some(name) = &input.name {
        let trimmed = require_non_empty_segment("Gmail label name", name)?;
        patch.insert(
            "name".to_owned(),
            serde_json::Value::String(trimmed.to_owned()),
        );
    }
    if let Some(visible) = input.visible {
        let vis = if visible { "labelShow" } else { "labelHide" };
        patch.insert(
            "labelListVisibility".to_owned(),
            serde_json::Value::String(vis.to_owned()),
        );
    }
    if let Some(Some(bg)) = &input.color {
        patch.insert(
            "color".to_owned(),
            serde_json::json!({
                "backgroundColor": bg,
                "textColor": "#000000",
            }),
        );
    }

    let path = format!("labels/{}", encode_path_segment(label_id));
    let url = client.user_url(&path, &[])?;
    let body = serde_json::Value::Object(patch);
    let updated: GmailLabelResource = client
        .request_json(
            ctx,
            GmailRequest::new(
                Method::PATCH,
                &url,
                GmailQuotaCost::LABELS_PATCH,
                "label",
                label_id,
            )
            .with_json(&body),
        )
        .await?;

    Ok(label_to_container(
        ctx.account_id,
        &updated,
        &HashMap::new(),
    ))
}

/// Deletes a Gmail user label (`labels.delete`, 5 quota units).
pub async fn delete_container<B: TokenRefreshBackend>(
    client: &GmailClient<B>,
    ctx: &DriverCtx,
    remote_id: &str,
) -> DriverResult<()> {
    let label_id = require_non_empty_segment("Gmail label", remote_id)?;
    let path = format!("labels/{}", encode_path_segment(label_id));
    let url = client.user_url(&path, &[])?;
    client
        .request_empty(
            ctx,
            GmailRequest::new(
                Method::DELETE,
                &url,
                GmailQuotaCost::LABELS_DELETE,
                "label",
                label_id,
            ),
        )
        .await
}

/// Executes either an initial/full-reconciliation pass or an incremental `history.list`
/// delta sync with draft-churn coalescing, `404` recovery, and optional persistence into `storage`.
pub async fn sync_delta<B: TokenRefreshBackend>(
    client: &GmailClient<B>,
    ctx: &DriverCtx,
    checkpoint: Option<&str>,
    storage: Option<&storage_core::StorageBundle>,
) -> DriverResult<SyncBatch> {
    if let Some(store) = storage {
        let pairs = sync_containers_with_remote_ids(client, ctx).await?;
        super::ingest::persist_gmail_containers(store, ctx.account_id, &pairs).await?;
    }

    let parsed = match checkpoint {
        Some(raw) if !raw.trim().is_empty() => Some(GmailSyncCursor::parse(raw)?),
        _ => None,
    };

    match parsed {
        None => run_full_reconcile(client, ctx, None, None, false, storage).await,
        Some(cursor) if cursor.mode == GmailSyncMode::FullReconcile => {
            run_full_reconcile(
                client,
                ctx,
                Some(cursor.history_id),
                cursor.page_token,
                cursor.reset_from_expired_history,
                storage,
            )
            .await
        }
        Some(cursor) => run_incremental_history(client, ctx, cursor, storage).await,
    }
}

async fn run_full_reconcile<B: TokenRefreshBackend>(
    client: &GmailClient<B>,
    ctx: &DriverCtx,
    existing_anchor_history_id: Option<String>,
    page_token: Option<String>,
    reset_from_expired_history: bool,
    storage: Option<&storage_core::StorageBundle>,
) -> DriverResult<SyncBatch> {
    let anchor_history_id = match existing_anchor_history_id {
        Some(id) if !id.trim().is_empty() => id,
        _ => {
            let profile_url = client.user_url("profile", &[])?;
            let profile: GmailUserProfile = client
                .request_json(
                    ctx,
                    GmailRequest::new(
                        Method::GET,
                        &profile_url,
                        GmailQuotaCost::USERS_GET_PROFILE,
                        "profile",
                        &client.config().user_id,
                    )
                    .background(true),
                )
                .await?;
            profile.history_id
        }
    };

    let max_results = client.config().full_sync_page_size.to_string();
    let mut query: Vec<(&str, &str)> = vec![("maxResults", &max_results)];
    if let Some(ref token) = page_token
        && !token.trim().is_empty()
    {
        query.push(("pageToken", token));
    }

    let list_url = client.user_url("messages", &query)?;
    let list_resp: GmailMessageListResponse = client
        .request_json(
            ctx,
            GmailRequest::new(
                Method::GET,
                &list_url,
                GmailQuotaCost::MESSAGES_LIST,
                "message",
                "list",
            )
            .background(true),
        )
        .await?;

    let mut seen_ids = HashSet::with_capacity(list_resp.messages.len());
    let mut dirty_threads = HashSet::new();
    let mut upserted_count = 0usize;
    let mut deleted_count = 0usize;

    for msg in &list_resp.messages {
        let id = msg.id.trim();
        if id.is_empty() || !seen_ids.insert(id.to_owned()) {
            continue;
        }
        match fetch_or_ingest_message(client, ctx, storage, id, &mut dirty_threads).await? {
            MessageFetchOutcome::Present(_) => upserted_count = upserted_count.saturating_add(1),
            MessageFetchOutcome::Vanished404(_) => deleted_count = deleted_count.saturating_add(1),
        }
    }

    if let Some(store) = storage {
        super::ingest::rebuild_dirty_threads(store, ctx.account_id, &dirty_threads).await?;
    }

    let next_token = list_resp.next_page_token.filter(|t| !t.trim().is_empty());
    let has_more = next_token.is_some();
    let next_cursor = GmailSyncCursor {
        mode: if has_more {
            GmailSyncMode::FullReconcile
        } else {
            GmailSyncMode::Incremental
        },
        history_id: anchor_history_id,
        page_token: next_token,
        reset_from_expired_history,
    };

    Ok(SyncBatch {
        next_checkpoint: Some(next_cursor.encode()?),
        has_more,
        upserted_count,
        deleted_count,
    })
}

async fn run_incremental_history<B: TokenRefreshBackend>(
    client: &GmailClient<B>,
    ctx: &DriverCtx,
    cursor: GmailSyncCursor,
    storage: Option<&storage_core::StorageBundle>,
) -> DriverResult<SyncBatch> {
    let max_results = client.config().max_results_per_page.to_string();
    let max_pages = client.config().max_pagination_pages;
    let mut all_records = Vec::new();
    let mut page_token = cursor.page_token.clone().filter(|t| !t.trim().is_empty());
    let mut seen_tokens: HashSet<String> = page_token.iter().cloned().collect();
    let mut latest_history_id = cursor.history_id.clone();
    let mut pages_fetched = 0usize;

    loop {
        if pages_fetched >= max_pages {
            return Err(DriverError::Transient {
                detail: format!(
                    "Gmail history.list pagination exceeded maximum page limit ({max_pages})"
                ),
            });
        }
        pages_fetched = pages_fetched.saturating_add(1);

        let mut query: Vec<(&str, &str)> = vec![
            ("startHistoryId", &cursor.history_id),
            ("maxResults", &max_results),
        ];
        if let Some(ref token) = page_token {
            query.push(("pageToken", token));
        }

        let url = client.user_url("history", &query)?;
        let page = match fetch_history_page(client, ctx, &url, &cursor.history_id).await {
            Ok(page) => page,
            Err(err @ DriverError::CursorExpired { .. }) => {
                if client.config().propagate_cursor_expired {
                    return Err(err);
                }
                warn!(
                    expired_history_id = %cursor.history_id,
                    "Gmail history.list returned 404 (expired startHistoryId); resetting to full reconciliation"
                );
                return run_full_reconcile(client, ctx, None, None, true, storage).await;
            }
            Err(err) => return Err(err),
        };

        if let Some(hid) = page.history_id
            && !hid.trim().is_empty()
        {
            latest_history_id = hid;
        }
        all_records.extend(page.history);
        let Some(next) = page.next_page_token.filter(|t| !t.trim().is_empty()) else {
            break;
        };
        if !seen_tokens.insert(next.clone()) {
            return Err(DriverError::Transient {
                detail: format!(
                    "Gmail history.list pagination cycle detected on pageToken '{next}'"
                ),
            });
        }
        page_token = Some(next);
    }

    let delta = coalesce_history_records(&all_records);
    debug!(
        start_history_id = %cursor.history_id,
        latest_history_id = %latest_history_id,
        fetch_count = delta.fetch_ids.len(),
        delete_count = delta.delete_ids.len(),
        draft_churn_coalesced = delta.coalesced_draft_churn_count,
        "coalesced Gmail history delta"
    );

    let mut dirty_threads = HashSet::new();
    let mut upserted_count = 0usize;
    let mut deleted_count = delta.delete_ids.len();

    if let Some(store) = storage {
        for deleted_id in &delta.delete_ids {
            if let Some(tid) =
                super::ingest::delete_gmail_message(store, ctx.account_id, deleted_id).await?
            {
                dirty_threads.insert(tid);
            }
        }
    }

    for msg_id in &delta.fetch_ids {
        match fetch_or_ingest_message(client, ctx, storage, msg_id, &mut dirty_threads).await? {
            MessageFetchOutcome::Present(_) => upserted_count = upserted_count.saturating_add(1),
            MessageFetchOutcome::Vanished404(_) => {
                debug!(message_id = %msg_id, "message vanished (404) between history.list and messages.get");
                deleted_count = deleted_count.saturating_add(1);
            }
        }
    }

    if let Some(store) = storage {
        super::ingest::rebuild_dirty_threads(store, ctx.account_id, &dirty_threads).await?;
    }

    let next_cursor = GmailSyncCursor {
        mode: GmailSyncMode::Incremental,
        history_id: latest_history_id,
        page_token: None,
        reset_from_expired_history: false,
    };

    Ok(SyncBatch {
        next_checkpoint: Some(next_cursor.encode()?),
        has_more: false,
        upserted_count,
        deleted_count,
    })
}

/// Fetches a single `users.history.list` page, classifying HTTP `404` (expired `startHistoryId`)
/// as [`DriverError::CursorExpired`].
async fn fetch_history_page<B: TokenRefreshBackend>(
    client: &GmailClient<B>,
    ctx: &DriverCtx,
    url: &url::Url,
    start_history_id: &str,
) -> DriverResult<GmailHistoryListResponse> {
    match client
        .request_json::<GmailHistoryListResponse>(
            ctx,
            GmailRequest::new(
                Method::GET,
                url,
                GmailQuotaCost::HISTORY_LIST,
                "history",
                start_history_id,
            )
            .background(true),
        )
        .await
    {
        Ok(page) => Ok(page),
        Err(DriverError::NotFound { .. }) => Err(DriverError::CursorExpired {
            detail: format!(
                "Gmail history.list returned 404 for expired startHistoryId '{start_history_id}'"
            ),
        }),
        Err(err) => Err(err),
    }
}

async fn fetch_or_ingest_message<B: TokenRefreshBackend>(
    client: &GmailClient<B>,
    ctx: &DriverCtx,
    storage: Option<&storage_core::StorageBundle>,
    remote_id: &str,
    dirty_threads: &mut HashSet<ThreadId>,
) -> DriverResult<MessageFetchOutcome> {
    let outcome = if let Some(store) = storage {
        super::ingest::ingest_gmail_message(client, ctx, store, remote_id).await?
    } else {
        fetch_message_metadata_tolerant(client, ctx, remote_id).await?
    };
    if let Some(tid) = outcome.affected_thread_id() {
        dirty_threads.insert(tid);
    }
    Ok(outcome)
}

async fn fetch_message_metadata_tolerant<B: TokenRefreshBackend>(
    client: &GmailClient<B>,
    ctx: &DriverCtx,
    remote_id: &str,
) -> DriverResult<MessageFetchOutcome> {
    let msg_id = require_non_empty_segment("Gmail message", remote_id)?;
    let path = format!("messages/{}", encode_path_segment(msg_id));
    let url = client.user_url(&path, &[("format", "metadata")])?;
    match client
        .request_json::<serde_json::Value>(
            ctx,
            GmailRequest::new(
                Method::GET,
                &url,
                GmailQuotaCost::MESSAGES_GET,
                "message",
                msg_id,
            )
            .background(true),
        )
        .await
    {
        Ok(_) => Ok(MessageFetchOutcome::Present(None)),
        Err(DriverError::NotFound { .. }) => Ok(MessageFetchOutcome::Vanished404(None)),
        Err(err) => Err(err),
    }
}

/// Fetches a raw RFC 5322 message via `messages.get?format=raw` (60 quota units).
pub async fn fetch_raw_message<B: TokenRefreshBackend>(
    client: &GmailClient<B>,
    ctx: &DriverCtx,
    remote_id: &str,
) -> DriverResult<Bytes> {
    let msg_id = require_non_empty_segment("Gmail message", remote_id)?;
    let path = format!("messages/{}", encode_path_segment(msg_id));
    let url = client.user_url(&path, &[("format", "raw")])?;
    let resp: GmailRawMessageResponse = client
        .request_json(
            ctx,
            GmailRequest::new(
                Method::GET,
                &url,
                GmailQuotaCost::MESSAGES_GET_RAW,
                "message",
                msg_id,
            ),
        )
        .await?;

    let encoded = resp.raw.ok_or_else(|| DriverError::Transient {
        detail: format!("Gmail message '{msg_id}' response omitted 'raw' RFC 5322 payload"),
    })?;
    let decoded = decode_base64url_flexible(&encoded)?;
    Ok(Bytes::from(decoded))
}

/// Fetches a Gmail message attachment part via `messages.attachments.get` (20 quota units).
pub async fn fetch_attachment_stream<B: TokenRefreshBackend>(
    client: &GmailClient<B>,
    ctx: &DriverCtx,
    remote_message_id: &str,
    part_id: &str,
) -> DriverResult<BoxAsyncRead> {
    let msg_id = require_non_empty_segment("Gmail message", remote_message_id)?;
    let att_id = require_non_empty_segment("Gmail attachment", part_id)?;
    let path = format!(
        "messages/{}/attachments/{}",
        encode_path_segment(msg_id),
        encode_path_segment(att_id)
    );
    let url = client.user_url(&path, &[])?;
    let resp: GmailAttachmentResponse = client
        .request_json(
            ctx,
            GmailRequest::new(
                Method::GET,
                &url,
                GmailQuotaCost::ATTACHMENTS_GET,
                "attachment",
                att_id,
            ),
        )
        .await?;

    let encoded = resp.data.ok_or_else(|| DriverError::NotFound {
        resource: "attachment",
        id: att_id.to_owned(),
    })?;
    let decoded = decode_base64url_flexible(&encoded)?;
    Ok(bytes_to_async_read(Bytes::from(decoded)))
}

/// Decodes Gmail's base64url strings regardless of whether `=` padding is present.
pub(crate) fn decode_base64url_flexible(input: &str) -> DriverResult<Vec<u8>> {
    let trimmed = input.trim();
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .map_err(|err| DriverError::Transient {
            detail: format!("failed to decode Gmail base64url payload: {err}"),
        })
}
