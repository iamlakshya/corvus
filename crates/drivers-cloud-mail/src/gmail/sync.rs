//! Gmail label-first container sync, incremental `history.list` delta sync with
//! draft-churn coalescing, `404` expired-history & vanished-message reconciliation,
//! and raw MIME / attachment retrieval.

use std::collections::{BTreeMap, HashMap, HashSet};

use base64::Engine;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use bytes::Bytes;
use core_model::{AccountId, Container, ContainerId, ContainerKind, StandardContainerRole};
use engine::{
    BoxAsyncRead, ContainerCreateInput, ContainerUpdateInput, DriverCtx, DriverError, DriverResult,
    SyncBatch,
};
use reqwest::Method;
use runtime_net::TokenRefreshBackend;
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

use crate::common::{bytes_to_async_read, deterministic_container_id, encode_path_segment};
use crate::gmail::{GmailClient, GmailQuotaCost};

const GMAIL_CONTAINER_NAMESPACE: &str = "gmail-label";

/// Execution mode encoded inside [`GmailSyncCursor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GmailSyncMode {
    /// Initial or reset full mailbox reconciliation paginated via `messages.list`.
    FullReconcile,
    /// Steady-state incremental sync anchored at `history_id` via `history.list`.
    Incremental,
}

/// Serializable sync checkpoint stored in `SyncCheckpoint.cursor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GmailSyncCursor {
    pub mode: GmailSyncMode,
    pub history_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_token: Option<String>,
    /// Set to `true` when the previous incremental cursor expired (`404`) and triggered a reset.
    #[serde(default)]
    pub reset_from_expired_history: bool,
}

impl GmailSyncCursor {
    /// Parses a serialized JSON [`GmailSyncCursor`] or a bare numeric `historyId` string.
    pub fn parse(raw: &str) -> DriverResult<Self> {
        let trimmed = raw.trim();
        if trimmed.starts_with('{') {
            serde_json::from_str(trimmed).map_err(|err| DriverError::InvalidInput {
                detail: format!("invalid Gmail sync cursor JSON: {err}"),
            })
        } else if !trimmed.is_empty() {
            Ok(Self {
                mode: GmailSyncMode::Incremental,
                history_id: trimmed.to_owned(),
                page_token: None,
                reset_from_expired_history: false,
            })
        } else {
            Err(DriverError::InvalidInput {
                detail: "Gmail sync cursor must not be empty".to_owned(),
            })
        }
    }

    /// Serializes the cursor into compact JSON for persistence in `SyncCheckpoint`.
    pub fn encode(&self) -> DriverResult<String> {
        serde_json::to_string(self).map_err(|err| DriverError::InvalidInput {
            detail: format!("failed to encode Gmail sync cursor: {err}"),
        })
    }
}

/// Minimal Gmail message reference embedded inside `history.list` events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GmailMessageRef {
    pub id: String,
    #[serde(rename = "threadId", default)]
    pub thread_id: Option<String>,
    #[serde(rename = "labelIds", default)]
    pub label_ids: Vec<String>,
}

/// Wrapper for `messagesAdded` / `messagesDeleted` entries in `history.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GmailHistoryMessageEvent {
    pub message: GmailMessageRef,
}

/// Wrapper for `labelsAdded` / `labelsRemoved` entries in `history.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GmailHistoryLabelEvent {
    pub message: GmailMessageRef,
    #[serde(rename = "labelIds", default)]
    pub label_ids: Vec<String>,
}

/// Single history record returned by Gmail `users.history.list`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GmailHistoryRecord {
    pub id: String,
    #[serde(rename = "messagesAdded", default)]
    pub messages_added: Vec<GmailHistoryMessageEvent>,
    #[serde(rename = "messagesDeleted", default)]
    pub messages_deleted: Vec<GmailHistoryMessageEvent>,
    #[serde(rename = "labelsAdded", default)]
    pub labels_added: Vec<GmailHistoryLabelEvent>,
    #[serde(rename = "labelsRemoved", default)]
    pub labels_removed: Vec<GmailHistoryLabelEvent>,
}

/// Coalesced per-message net operations derived from a batch of Gmail history records.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CoalescedHistoryDelta {
    /// Deduplicated remote message IDs that require a single `messages.get` fetch.
    pub fetch_ids: Vec<String>,
    /// Deduplicated remote message IDs that were deleted (and NOT created within the same batch).
    pub delete_ids: Vec<String>,
    /// Count of ephemeral messages created and deleted within the same batch (draft churn)
    /// that required zero `messages.get` RPCs.
    pub coalesced_draft_churn_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CoalescedOp {
    /// Added during this batch and still alive (requires 1 fetch).
    AddedAlive,
    /// Existed prior to this batch and had label/state updates (requires 1 fetch).
    ModifiedAlive,
    /// Added and then deleted within this exact same batch (0 fetches, 0 external deletes).
    EphemeralChurn,
    /// Existed prior to this batch and was deleted (0 fetches, 1 delete).
    DeletedExisting,
}

/// Coalesces an ordered slice of [`GmailHistoryRecord`]s per `messageId` so rapid draft
/// save/update/delete churn never wastes quota on redundant or doomed `messages.get` RPCs.
#[must_use]
pub fn coalesce_history_records(records: &[GmailHistoryRecord]) -> CoalescedHistoryDelta {
    let mut state: BTreeMap<String, CoalescedOp> = BTreeMap::new();

    for record in records {
        for added in &record.messages_added {
            let id = &added.message.id;
            if id.is_empty() {
                continue;
            }
            state
                .entry(id.clone())
                .and_modify(|op| {
                    *op = match *op {
                        CoalescedOp::DeletedExisting => CoalescedOp::ModifiedAlive,
                        CoalescedOp::EphemeralChurn | CoalescedOp::AddedAlive => {
                            CoalescedOp::AddedAlive
                        }
                        CoalescedOp::ModifiedAlive => CoalescedOp::ModifiedAlive,
                    };
                })
                .or_insert(CoalescedOp::AddedAlive);
        }

        for label_ev in record
            .labels_added
            .iter()
            .chain(record.labels_removed.iter())
        {
            let id = &label_ev.message.id;
            if id.is_empty() {
                continue;
            }
            state
                .entry(id.clone())
                .and_modify(|op| {
                    if matches!(*op, CoalescedOp::DeletedExisting) {
                        *op = CoalescedOp::ModifiedAlive;
                    }
                })
                .or_insert(CoalescedOp::ModifiedAlive);
        }

        for deleted in &record.messages_deleted {
            let id = &deleted.message.id;
            if id.is_empty() {
                continue;
            }
            state
                .entry(id.clone())
                .and_modify(|op| {
                    *op = match *op {
                        CoalescedOp::AddedAlive | CoalescedOp::EphemeralChurn => {
                            CoalescedOp::EphemeralChurn
                        }
                        CoalescedOp::ModifiedAlive | CoalescedOp::DeletedExisting => {
                            CoalescedOp::DeletedExisting
                        }
                    };
                })
                .or_insert(CoalescedOp::DeletedExisting);
        }
    }

    let mut delta = CoalescedHistoryDelta::default();
    for (id, op) in state {
        match op {
            CoalescedOp::AddedAlive | CoalescedOp::ModifiedAlive => delta.fetch_ids.push(id),
            CoalescedOp::DeletedExisting => delta.delete_ids.push(id),
            CoalescedOp::EphemeralChurn => {
                delta.coalesced_draft_churn_count =
                    delta.coalesced_draft_churn_count.saturating_add(1);
            }
        }
    }
    delta
}

#[derive(Debug, Deserialize)]
struct GmailProfileResponse {
    #[serde(rename = "historyId")]
    history_id: String,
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
    #[allow(dead_code)]
    id: String,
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

/// Synchronizes all Gmail system and user labels (`labels.list`, 1 quota unit).
pub async fn sync_containers<B: TokenRefreshBackend>(
    client: &GmailClient<B>,
    ctx: &DriverCtx,
) -> DriverResult<Vec<Container>> {
    let url = client.user_url("labels", &[])?;
    let resp: GmailLabelsListResponse = client
        .request_json(
            ctx,
            Method::GET,
            &url,
            None,
            GmailQuotaCost::LABELS_LIST,
            false,
            "label",
            "list",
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
        .map(|label| label_to_container(ctx.account_id, label, &path_to_id))
        .collect())
}

/// Creates a new Gmail user label (`labels.create`, 5 quota units).
pub async fn create_container<B: TokenRefreshBackend>(
    client: &GmailClient<B>,
    ctx: &DriverCtx,
    input: &ContainerCreateInput,
) -> DriverResult<Container> {
    let trimmed = input.name.trim();
    if trimmed.is_empty() {
        return Err(DriverError::InvalidInput {
            detail: "Gmail label name must not be empty".to_owned(),
        });
    }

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
            Method::POST,
            &url,
            Some(&body),
            GmailQuotaCost::LABELS_CREATE,
            false,
            "label",
            &full_name,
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
    let mut patch = serde_json::Map::new();
    if let Some(name) = &input.name {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(DriverError::InvalidInput {
                detail: "Gmail label name must not be empty".to_owned(),
            });
        }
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

    let path = format!("labels/{}", encode_path_segment(remote_id));
    let url = client.user_url(&path, &[])?;
    let body = serde_json::Value::Object(patch);
    let updated: GmailLabelResource = client
        .request_json(
            ctx,
            Method::PATCH,
            &url,
            Some(&body),
            GmailQuotaCost::LABELS_PATCH,
            false,
            "label",
            remote_id,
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
    let path = format!("labels/{}", encode_path_segment(remote_id));
    let url = client.user_url(&path, &[])?;
    client
        .request_empty(
            ctx,
            Method::DELETE,
            &url,
            None,
            GmailQuotaCost::LABELS_DELETE,
            false,
            "label",
            remote_id,
        )
        .await
}

/// Executes either an initial/full-reconciliation pass or an incremental `history.list`
/// delta sync with draft-churn coalescing and `404` recovery.
pub async fn sync_delta<B: TokenRefreshBackend>(
    client: &GmailClient<B>,
    ctx: &DriverCtx,
    checkpoint: Option<&str>,
) -> DriverResult<SyncBatch> {
    let parsed = match checkpoint {
        Some(raw) if !raw.trim().is_empty() => Some(GmailSyncCursor::parse(raw)?),
        _ => None,
    };

    match parsed {
        None => run_full_reconcile(client, ctx, None, None, false).await,
        Some(cursor) if cursor.mode == GmailSyncMode::FullReconcile => {
            run_full_reconcile(
                client,
                ctx,
                Some(cursor.history_id),
                cursor.page_token,
                cursor.reset_from_expired_history,
            )
            .await
        }
        Some(cursor) => run_incremental_history(client, ctx, cursor).await,
    }
}

async fn run_full_reconcile<B: TokenRefreshBackend>(
    client: &GmailClient<B>,
    ctx: &DriverCtx,
    existing_anchor_history_id: Option<String>,
    page_token: Option<String>,
    reset_from_expired_history: bool,
) -> DriverResult<SyncBatch> {
    let anchor_history_id = match existing_anchor_history_id {
        Some(id) if !id.is_empty() => id,
        _ => {
            let profile_url = client.user_url("profile", &[])?;
            let profile: GmailProfileResponse = client
                .request_json(
                    ctx,
                    Method::GET,
                    &profile_url,
                    None,
                    GmailQuotaCost::USERS_GET_PROFILE,
                    true,
                    "profile",
                    &client.config().user_id,
                )
                .await?;
            profile.history_id
        }
    };

    let max_results = client.config().max_results_per_page.to_string();
    let mut query: Vec<(&str, &str)> = vec![("maxResults", &max_results)];
    if let Some(ref token) = page_token {
        query.push(("pageToken", token));
    }

    let list_url = client.user_url("messages", &query)?;
    let list_resp: GmailMessageListResponse = client
        .request_json(
            ctx,
            Method::GET,
            &list_url,
            None,
            GmailQuotaCost::MESSAGES_LIST,
            true,
            "message",
            "list",
        )
        .await?;

    let mut seen_ids = HashSet::with_capacity(list_resp.messages.len());
    let mut upserted_count = 0usize;
    let mut deleted_count = 0usize;

    for msg in &list_resp.messages {
        if !seen_ids.insert(msg.id.clone()) {
            continue;
        }
        match fetch_message_metadata_tolerant(client, ctx, &msg.id).await? {
            FetchOutcome::Present => upserted_count = upserted_count.saturating_add(1),
            FetchOutcome::Vanished404 => deleted_count = deleted_count.saturating_add(1),
        }
    }

    let has_more = list_resp.next_page_token.is_some();
    let next_cursor = if let Some(next_token) = list_resp.next_page_token {
        GmailSyncCursor {
            mode: GmailSyncMode::FullReconcile,
            history_id: anchor_history_id,
            page_token: Some(next_token),
            reset_from_expired_history,
        }
    } else {
        GmailSyncCursor {
            mode: GmailSyncMode::Incremental,
            history_id: anchor_history_id,
            page_token: None,
            reset_from_expired_history,
        }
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
) -> DriverResult<SyncBatch> {
    let max_results = client.config().max_results_per_page.to_string();
    let mut all_records = Vec::new();
    let mut page_token = cursor.page_token.clone();
    let mut latest_history_id = cursor.history_id.clone();

    loop {
        let mut query: Vec<(&str, &str)> = vec![
            ("startHistoryId", &cursor.history_id),
            ("maxResults", &max_results),
        ];
        if let Some(ref token) = page_token {
            query.push(("pageToken", token));
        }

        let url = client.user_url("history", &query)?;
        let resp: Result<GmailHistoryListResponse, DriverError> = client
            .request_json(
                ctx,
                Method::GET,
                &url,
                None,
                GmailQuotaCost::HISTORY_LIST,
                true,
                "history",
                &cursor.history_id,
            )
            .await;

        match resp {
            Ok(page) => {
                if let Some(hid) = page.history_id {
                    latest_history_id = hid;
                }
                all_records.extend(page.history);
                if let Some(next) = page.next_page_token {
                    page_token = Some(next);
                } else {
                    break;
                }
            }
            Err(DriverError::NotFound { .. }) => {
                // Gmail returns 404 when startHistoryId is too old/expired.
                // Trigger automatic full-reconciliation cursor reset cleanly.
                warn!(
                    expired_history_id = %cursor.history_id,
                    "Gmail history.list returned 404 (expired startHistoryId); resetting to full reconciliation"
                );
                return run_full_reconcile(client, ctx, None, None, true).await;
            }
            Err(err) => return Err(err),
        }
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

    let mut upserted_count = 0usize;
    let mut deleted_count = delta.delete_ids.len();

    for msg_id in &delta.fetch_ids {
        match fetch_message_metadata_tolerant(client, ctx, msg_id).await? {
            FetchOutcome::Present => upserted_count = upserted_count.saturating_add(1),
            FetchOutcome::Vanished404 => {
                debug!(message_id = %msg_id, "message vanished (404) between history.list and messages.get");
                deleted_count = deleted_count.saturating_add(1);
            }
        }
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

enum FetchOutcome {
    Present,
    Vanished404,
}

async fn fetch_message_metadata_tolerant<B: TokenRefreshBackend>(
    client: &GmailClient<B>,
    ctx: &DriverCtx,
    remote_id: &str,
) -> DriverResult<FetchOutcome> {
    let path = format!("messages/{}", encode_path_segment(remote_id));
    let url = client.user_url(&path, &[("format", "metadata")])?;
    let res: Result<serde_json::Value, DriverError> = client
        .request_json(
            ctx,
            Method::GET,
            &url,
            None,
            GmailQuotaCost::MESSAGES_GET,
            true,
            "message",
            remote_id,
        )
        .await;
    match res {
        Ok(_) => Ok(FetchOutcome::Present),
        Err(DriverError::NotFound { .. }) => Ok(FetchOutcome::Vanished404),
        Err(err) => Err(err),
    }
}

/// Fetches a raw RFC 5322 message via `messages.get?format=raw` (5 quota units).
pub async fn fetch_raw_message<B: TokenRefreshBackend>(
    client: &GmailClient<B>,
    ctx: &DriverCtx,
    remote_id: &str,
) -> DriverResult<Bytes> {
    let path = format!("messages/{}", encode_path_segment(remote_id));
    let url = client.user_url(&path, &[("format", "raw")])?;
    let resp: GmailRawMessageResponse = client
        .request_json(
            ctx,
            Method::GET,
            &url,
            None,
            GmailQuotaCost::MESSAGES_GET,
            false,
            "message",
            remote_id,
        )
        .await?;

    let encoded = resp.raw.ok_or_else(|| DriverError::Transient {
        detail: format!("Gmail message '{remote_id}' response omitted 'raw' RFC 5322 payload"),
    })?;
    let decoded = decode_base64url_flexible(&encoded)?;
    Ok(Bytes::from(decoded))
}

/// Fetches a Gmail message attachment part via `messages.attachments.get` (5 quota units).
pub async fn fetch_attachment_stream<B: TokenRefreshBackend>(
    client: &GmailClient<B>,
    ctx: &DriverCtx,
    remote_message_id: &str,
    part_id: &str,
) -> DriverResult<BoxAsyncRead> {
    let path = format!(
        "messages/{}/attachments/{}",
        encode_path_segment(remote_message_id),
        encode_path_segment(part_id)
    );
    let url = client.user_url(&path, &[])?;
    let resp: GmailAttachmentResponse = client
        .request_json(
            ctx,
            Method::GET,
            &url,
            None,
            GmailQuotaCost::ATTACHMENTS_GET,
            false,
            "attachment",
            part_id,
        )
        .await?;

    let encoded = resp.data.ok_or_else(|| DriverError::NotFound {
        resource: "attachment",
        id: part_id.to_owned(),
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
