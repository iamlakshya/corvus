//! Microsoft Graph message mutations (`PATCH`, `POST /move`, `DELETE`),
//! draft create/update, `VerifiedOutbound`-guarded `POST /sendMail` (plus
//! large-draft `> 3 MiB` upload session + `POST /send`), and `$search`/`$filter`
//! remote search translation.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use core_model::{Keyword, SearchExpr, SearchFilterField, SearchQueryAst};
use engine::{
    DraftUploadResult, DriverCtx, DriverError, DriverResult, MessageMutation, RawMimePayload,
    SendResult, VerifiedOutbound,
};
use reqwest::Method;
use runtime_net::TokenRefreshBackend;
use serde::Deserialize;

use crate::common::encode_path_segment;
use crate::graph::client::{GraphClient, GraphRequestOptions};

#[derive(Debug, Deserialize)]
struct GraphIdResponse {
    id: String,
    #[serde(rename = "changeKey", default)]
    change_key: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GraphUploadSessionResponse {
    #[serde(rename = "uploadUrl")]
    upload_url: String,
}

#[derive(Debug, Deserialize)]
struct GraphSearchListResponse {
    #[serde(default)]
    value: Vec<GraphIdResponse>,
}

/// Translated Microsoft Graph query plan (`$filter` or `$search` + optional folder scope).
///
/// Microsoft Graph forbids sending `$search` and `$filter` together on `/messages`,
/// so structured-only queries compile cleanly to OData `$filter` while free-text,
/// phrase, or boolean `OR`/`NOT` queries compile to KQL `$search`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GraphSearchPlan {
    Filter {
        filter: String,
        folder_scope: Option<String>,
    },
    Search {
        search: String,
        folder_scope: Option<String>,
    },
    Unfiltered {
        folder_scope: Option<String>,
    },
}

/// Applies read/flag/category `PATCH` updates and optional folder `POST /move` to a Graph message.
///
/// Because every Graph request includes `Prefer: IdType="ImmutableId"`, moving a message
/// across folders preserves its immutable ID.
pub async fn mutate_message<B: TokenRefreshBackend>(
    client: &GraphClient<B>,
    ctx: &DriverCtx,
    remote_id: &str,
    mutation: &MessageMutation,
) -> DriverResult<()> {
    let mut patch = serde_json::Map::new();
    let mut categories: Vec<String> = Vec::new();

    for kw in &mutation.add_keywords {
        match kw {
            Keyword::Seen => {
                patch.insert("isRead".to_owned(), serde_json::Value::Bool(true));
            }
            Keyword::Flagged => {
                patch.insert(
                    "flag".to_owned(),
                    serde_json::json!({ "flagStatus": "flagged" }),
                );
            }
            Keyword::Custom(tag) if !tag.is_empty() => categories.push(tag.clone()),
            _ => {}
        }
    }

    for kw in &mutation.remove_keywords {
        match kw {
            Keyword::Seen => {
                patch.insert("isRead".to_owned(), serde_json::Value::Bool(false));
            }
            Keyword::Flagged => {
                patch.insert(
                    "flag".to_owned(),
                    serde_json::json!({ "flagStatus": "notFlagged" }),
                );
            }
            _ => {}
        }
    }

    if !categories.is_empty() {
        patch.insert("categories".to_owned(), serde_json::json!(categories));
    }

    if !patch.is_empty() {
        let path = format!("messages/{}", encode_path_segment(remote_id));
        let url = client.mailbox_url(&path, &[])?;
        let body = serde_json::to_vec(&serde_json::Value::Object(patch)).map_err(|err| {
            DriverError::InvalidInput {
                detail: format!("failed to serialize Graph PATCH body: {err}"),
            }
        })?;
        let opts = GraphRequestOptions {
            content_type: Some("application/json"),
            ..GraphRequestOptions::default()
        };
        client
            .request_empty(
                ctx,
                Method::PATCH,
                &url,
                Some(Bytes::from(body)),
                &opts,
                "message",
                remote_id,
            )
            .await?;
    }

    if let Some(dest_folder) = mutation
        .add_remote_containers
        .iter()
        .find(|c| !c.trim().is_empty())
    {
        let move_path = format!("messages/{}/move", encode_path_segment(remote_id));
        let move_url = client.mailbox_url(&move_path, &[])?;
        let body = serde_json::to_vec(&serde_json::json!({
            "destinationId": dest_folder.trim(),
        }))
        .map_err(|err| DriverError::InvalidInput {
            detail: format!("failed to serialize Graph move body: {err}"),
        })?;
        let opts = GraphRequestOptions {
            content_type: Some("application/json"),
            ..GraphRequestOptions::default()
        };
        client
            .request_empty(
                ctx,
                Method::POST,
                &move_url,
                Some(Bytes::from(body)),
                &opts,
                "message",
                remote_id,
            )
            .await?;
    }

    Ok(())
}

/// Appends a raw RFC 5322 message into `remote_container_id` via Graph MIME `POST`
/// (`Content-Type: text/plain` base64 MIME) and applies initial read/flag state.
pub async fn append_raw_message<B: TokenRefreshBackend>(
    client: &GraphClient<B>,
    ctx: &DriverCtx,
    remote_container_id: &str,
    raw_mime: Bytes,
    keywords: &[Keyword],
) -> DriverResult<String> {
    let path = if remote_container_id.trim().is_empty() {
        "messages".to_owned()
    } else {
        format!(
            "mailFolders/{}/messages",
            encode_path_segment(remote_container_id.trim())
        )
    };
    let url = client.mailbox_url(&path, &[])?;
    let encoded = BASE64_STANDARD.encode(&raw_mime);
    let opts = GraphRequestOptions {
        content_type: Some("text/plain"),
        ..GraphRequestOptions::default()
    };

    let created: GraphIdResponse = client
        .request_json(
            ctx,
            Method::POST,
            &url,
            Some(Bytes::from(encoded)),
            &opts,
            "message",
            "append",
        )
        .await?;

    if !keywords.is_empty() {
        let mutation = MessageMutation {
            add_keywords: keywords.to_vec(),
            ..MessageMutation::default()
        };
        mutate_message(client, ctx, &created.id, &mutation).await?;
    }

    Ok(created.id)
}

/// Permanently deletes a Microsoft Graph message (`DELETE {prefix}/messages/{id}`).
pub async fn purge_message<B: TokenRefreshBackend>(
    client: &GraphClient<B>,
    ctx: &DriverCtx,
    remote_id: &str,
) -> DriverResult<()> {
    let path = format!("messages/{}", encode_path_segment(remote_id));
    let url = client.mailbox_url(&path, &[])?;
    let opts = GraphRequestOptions::default();
    match client
        .request_empty(ctx, Method::DELETE, &url, None, &opts, "message", remote_id)
        .await
    {
        Ok(()) | Err(DriverError::NotFound { .. }) => Ok(()),
        Err(err) => Err(err),
    }
}

/// Creates or rotates a Microsoft Graph draft using raw base64 MIME (`POST {prefix}/messages`,
/// `Content-Type: text/plain`). When `existing_remote_id` is supplied, creates the replacement
/// MIME draft first and then removes the superseded draft so no draft content is lost mid-flight.
pub async fn upsert_draft<B: TokenRefreshBackend>(
    client: &GraphClient<B>,
    ctx: &DriverCtx,
    existing_remote_id: Option<&str>,
    raw_mime: Bytes,
) -> DriverResult<DraftUploadResult> {
    let url = client.mailbox_url("messages", &[])?;
    let encoded = BASE64_STANDARD.encode(&raw_mime);
    let opts = GraphRequestOptions {
        content_type: Some("text/plain"),
        ..GraphRequestOptions::default()
    };

    let created: GraphIdResponse = client
        .request_json(
            ctx,
            Method::POST,
            &url,
            Some(Bytes::from(encoded)),
            &opts,
            "draft",
            "create",
        )
        .await?;

    if let Some(old_id) = existing_remote_id
        .map(str::trim)
        .filter(|id| !id.is_empty() && *id != created.id)
    {
        let _ = delete_draft(client, ctx, old_id).await;
    }

    Ok(DraftUploadResult {
        remote_id: created.id,
        etag_or_modseq: created.change_key,
    })
}

/// Deletes a Microsoft Graph draft (`DELETE {prefix}/messages/{id}`), tolerating `404`.
pub async fn delete_draft<B: TokenRefreshBackend>(
    client: &GraphClient<B>,
    ctx: &DriverCtx,
    remote_id: &str,
) -> DriverResult<()> {
    purge_message(client, ctx, remote_id).await
}

/// Dispatches an outbound RFC 5322 message via Microsoft Graph, strictly requiring a
/// compile-time [`VerifiedOutbound<RawMimePayload>`] witness.
pub async fn send_raw<B: TokenRefreshBackend>(
    client: &GraphClient<B>,
    ctx: &DriverCtx,
    outbound: VerifiedOutbound<RawMimePayload>,
) -> DriverResult<SendResult> {
    let payload = outbound.into_payload();
    send_payload(client, ctx, &payload).await
}

/// Internal verified-send dispatcher supporting both:
/// - `<= simple_send_limit_bytes` (default 3 MiB): direct MIME `POST {prefix}/sendMail`
///   with `Content-Type: text/plain` base64 MIME body.
/// - `> simple_send_limit_bytes`: create draft -> attachment upload session -> `POST /messages/{id}/send`.
pub(crate) async fn send_payload<B: TokenRefreshBackend>(
    client: &GraphClient<B>,
    ctx: &DriverCtx,
    payload: &RawMimePayload,
) -> DriverResult<SendResult> {
    if payload.raw_mime.len() <= client.config().simple_send_limit_bytes {
        let url = client.mailbox_url("sendMail", &[])?;
        let encoded = BASE64_STANDARD.encode(&payload.raw_mime);
        client
            .execute_send(ctx, &url, Some(Bytes::from(encoded)), Some("text/plain"))
            .await?;

        return Ok(SendResult {
            remote_message_id: None,
            remote_submission_id: None,
            held_until: None,
            // Graph MIME sendMail implicitly files a copy in Sent Items (`AutoFiledByServer`).
            sent_copy_filed: true,
        });
    }

    send_large_via_draft_session(client, ctx, payload).await
}

async fn send_large_via_draft_session<B: TokenRefreshBackend>(
    client: &GraphClient<B>,
    ctx: &DriverCtx,
    payload: &RawMimePayload,
) -> DriverResult<SendResult> {
    // Step 1: Create draft shell with envelope recipients and subject.
    let to_recipients: Vec<serde_json::Value> = payload
        .envelope_recipients
        .iter()
        .map(|addr| {
            serde_json::json!({
                "emailAddress": { "address": addr }
            })
        })
        .collect();
    let draft_body = serde_json::to_vec(&serde_json::json!({
        "subject": payload.subject,
        "toRecipients": to_recipients,
    }))
    .map_err(|err| DriverError::InvalidInput {
        detail: format!("failed to serialize Graph large draft shell: {err}"),
    })?;

    let create_url = client.mailbox_url("messages", &[])?;
    let json_opts = GraphRequestOptions {
        content_type: Some("application/json"),
        ..GraphRequestOptions::default()
    };
    let draft: GraphIdResponse = client
        .request_json(
            ctx,
            Method::POST,
            &create_url,
            Some(Bytes::from(draft_body)),
            &json_opts,
            "draft",
            "large_send",
        )
        .await?;

    // Step 2: Create Graph attachment upload session for the large payload.
    let total_size = payload.raw_mime.len();
    let session_path = format!(
        "messages/{}/attachments/createUploadSession",
        encode_path_segment(&draft.id)
    );
    let session_url = client.mailbox_url(&session_path, &[])?;
    let session_body = serde_json::to_vec(&serde_json::json!({
        "AttachmentItem": {
            "attachmentType": "file",
            "name": "message.eml",
            "size": total_size,
            "contentType": "message/rfc822",
        }
    }))
    .map_err(|err| DriverError::InvalidInput {
        detail: format!("failed to serialize Graph upload session request: {err}"),
    })?;

    let session: GraphUploadSessionResponse = client
        .request_json(
            ctx,
            Method::POST,
            &session_url,
            Some(Bytes::from(session_body)),
            &json_opts,
            "upload_session",
            &draft.id,
        )
        .await?;

    // Step 3: Upload payload in bounded chunks via PUT with Content-Range.
    let upload_url = client.parse_odata_link(&session.upload_url)?;
    let chunk_size = client.config().simple_send_limit_bytes.max(1);
    let mut offset = 0usize;
    while offset < total_size {
        let end_exclusive = (offset + chunk_size).min(total_size);
        let chunk = payload.raw_mime.slice(offset..end_exclusive);
        let range = format!("bytes {offset}-{}/{total_size}", end_exclusive - 1);
        let put_opts = GraphRequestOptions {
            content_type: Some("application/octet-stream"),
            content_range: Some(&range),
            ..GraphRequestOptions::default()
        };
        client
            .request_empty(
                ctx,
                Method::PUT,
                &upload_url,
                Some(chunk),
                &put_opts,
                "upload_chunk",
                &draft.id,
            )
            .await?;
        offset = end_exclusive;
    }

    // Step 4: Dispatch draft via POST /messages/{draft_id}/send (non-idempotent -> AmbiguousSend safe).
    let send_path = format!("messages/{}/send", encode_path_segment(&draft.id));
    let send_url = client.mailbox_url(&send_path, &[])?;
    client.execute_send(ctx, &send_url, None, None).await?;

    Ok(SendResult {
        remote_message_id: Some(draft.id),
        remote_submission_id: None,
        held_until: None,
        sent_copy_filed: true,
    })
}

/// Executes a remote server search via Microsoft Graph `$filter` or `$search`.
pub async fn server_search<B: TokenRefreshBackend>(
    client: &GraphClient<B>,
    ctx: &DriverCtx,
    query: &SearchQueryAst,
) -> DriverResult<Vec<String>> {
    let plan = translate_graph_search_query(query);
    let top = query.limit.clamp(1, 250).to_string();

    let (folder_scope, mut params, eventual_consistency) = match &plan {
        GraphSearchPlan::Filter {
            filter,
            folder_scope,
        } => (
            folder_scope.as_deref(),
            vec![
                ("$select", "id"),
                ("$top", top.as_str()),
                ("$filter", filter.as_str()),
            ],
            false,
        ),
        GraphSearchPlan::Search {
            search,
            folder_scope,
        } => (
            folder_scope.as_deref(),
            vec![
                ("$select", "id"),
                ("$top", top.as_str()),
                ("$search", search.as_str()),
            ],
            true,
        ),
        GraphSearchPlan::Unfiltered { folder_scope } => (
            folder_scope.as_deref(),
            vec![("$select", "id"), ("$top", top.as_str())],
            false,
        ),
    };

    let path = match folder_scope {
        Some(folder) if !folder.is_empty() => {
            format!("mailFolders/{}/messages", encode_path_segment(folder))
        }
        _ => "messages".to_owned(),
    };
    let url = client.mailbox_url(&path, &params)?;
    params.clear();

    let opts = GraphRequestOptions {
        eventual_consistency,
        ..GraphRequestOptions::default()
    };
    let resp: GraphSearchListResponse = client
        .request_json(ctx, Method::GET, &url, None, &opts, "search", &path)
        .await?;

    Ok(resp.value.into_iter().map(|m| m.id).collect())
}

/// Translates a canonical [`SearchQueryAst`] into a [`GraphSearchPlan`] choosing
/// between OData `$filter` (for pure structured filters) and KQL `$search` (for
/// free-text / phrases / `OR` / `NOT` expressions).
#[must_use]
pub fn translate_graph_search_query(query: &SearchQueryAst) -> GraphSearchPlan {
    let Some(ref expr) = query.expr else {
        let trimmed = query.raw_query.trim();
        if trimmed.is_empty() {
            return GraphSearchPlan::Unfiltered { folder_scope: None };
        }
        return GraphSearchPlan::Search {
            search: format!("\"{}\"", escape_kql(trimmed)),
            folder_scope: None,
        };
    };

    let mut folder_scope: Option<String> = None;
    let mut filter_clauses: Vec<String> = Vec::new();
    if try_collect_odata_filters(expr, &mut folder_scope, &mut filter_clauses) {
        if filter_clauses.is_empty() {
            return GraphSearchPlan::Unfiltered { folder_scope };
        }
        return GraphSearchPlan::Filter {
            filter: filter_clauses.join(" and "),
            folder_scope,
        };
    }

    let mut kql_folder_scope: Option<String> = None;
    let kql = build_kql(expr, &mut kql_folder_scope);
    if kql.is_empty() {
        GraphSearchPlan::Unfiltered {
            folder_scope: kql_folder_scope,
        }
    } else {
        GraphSearchPlan::Search {
            search: format!("\"{}\"", escape_kql(&kql)),
            folder_scope: kql_folder_scope,
        }
    }
}

fn try_collect_odata_filters(
    expr: &SearchExpr,
    folder_scope: &mut Option<String>,
    clauses: &mut Vec<String>,
) -> bool {
    match expr {
        SearchExpr::And { children } => children
            .iter()
            .all(|child| try_collect_odata_filters(child, folder_scope, clauses)),
        SearchExpr::Filter { field, value } => {
            let trimmed = value.trim();
            match field {
                SearchFilterField::Container => {
                    if !trimmed.is_empty() {
                        *folder_scope = Some(trimmed.to_owned());
                    }
                    true
                }
                SearchFilterField::Account | SearchFilterField::Profile => true,
                SearchFilterField::IsUnread => {
                    let is_read = is_falsy_flag(trimmed);
                    clauses.push(format!("isRead eq {is_read}"));
                    true
                }
                SearchFilterField::HasAttachment => {
                    let has_att = !is_falsy_flag(trimmed);
                    clauses.push(format!("hasAttachments eq {has_att}"));
                    true
                }
                SearchFilterField::IsStarred => {
                    let status = if is_falsy_flag(trimmed) {
                        "notFlagged"
                    } else {
                        "flagged"
                    };
                    clauses.push(format!("flag/flagStatus eq '{status}'"));
                    true
                }
                SearchFilterField::From => {
                    let escaped = escape_odata_str(trimmed);
                    clauses.push(format!("from/emailAddress/address eq '{escaped}'"));
                    true
                }
                SearchFilterField::Before => {
                    let ts = normalize_odata_timestamp(trimmed);
                    clauses.push(format!("receivedDateTime lt {ts}"));
                    true
                }
                SearchFilterField::After => {
                    let ts = normalize_odata_timestamp(trimmed);
                    clauses.push(format!("receivedDateTime ge {ts}"));
                    true
                }
                SearchFilterField::Category | SearchFilterField::Label => {
                    let escaped = escape_odata_str(trimmed);
                    clauses.push(format!("categories/any(c:c eq '{escaped}')"));
                    true
                }
                // Free-text or KQL-native fields use `$search`.
                SearchFilterField::To
                | SearchFilterField::Cc
                | SearchFilterField::Subject
                | SearchFilterField::Filename
                | SearchFilterField::LargerThan
                | SearchFilterField::SmallerThan => false,
            }
        }
        SearchExpr::Or { .. }
        | SearchExpr::Not { .. }
        | SearchExpr::Term { .. }
        | SearchExpr::Phrase { .. } => false,
    }
}

fn build_kql(expr: &SearchExpr, folder_scope: &mut Option<String>) -> String {
    match expr {
        SearchExpr::And { children } => {
            let parts: Vec<String> = children
                .iter()
                .map(|c| build_kql(c, folder_scope))
                .filter(|s| !s.is_empty())
                .collect();
            parts.join(" AND ")
        }
        SearchExpr::Or { children } => {
            let parts: Vec<String> = children
                .iter()
                .map(|c| build_kql(c, folder_scope))
                .filter(|s| !s.is_empty())
                .collect();
            match parts.len() {
                0 => String::new(),
                1 => parts[0].clone(),
                _ => format!("({})", parts.join(" OR ")),
            }
        }
        SearchExpr::Not { child } => {
            let inner = build_kql(child, folder_scope);
            if inner.is_empty() {
                String::new()
            } else {
                format!("NOT ({inner})")
            }
        }
        SearchExpr::Term { value } => value.trim().to_owned(),
        SearchExpr::Phrase { value } => format!("'{}'", value.trim().replace('\'', "")),
        SearchExpr::Filter { field, value } => {
            let trimmed = value.trim();
            match field {
                SearchFilterField::Container => {
                    if !trimmed.is_empty() {
                        *folder_scope = Some(trimmed.to_owned());
                    }
                    String::new()
                }
                SearchFilterField::Account | SearchFilterField::Profile => String::new(),
                SearchFilterField::From => format!("from:{trimmed}"),
                SearchFilterField::To => format!("to:{trimmed}"),
                SearchFilterField::Cc => format!("cc:{trimmed}"),
                SearchFilterField::Subject => format!("subject:{trimmed}"),
                SearchFilterField::Filename => format!("attachment:{trimmed}"),
                SearchFilterField::HasAttachment => {
                    if is_falsy_flag(trimmed) {
                        "hasAttachments:false".to_owned()
                    } else {
                        "hasAttachments:true".to_owned()
                    }
                }
                SearchFilterField::IsUnread => {
                    if is_falsy_flag(trimmed) {
                        "isRead:true".to_owned()
                    } else {
                        "isRead:false".to_owned()
                    }
                }
                SearchFilterField::IsStarred => {
                    if is_falsy_flag(trimmed) {
                        "NOT isFlagged:true".to_owned()
                    } else {
                        "isFlagged:true".to_owned()
                    }
                }
                SearchFilterField::Before => format!("received<{trimmed}"),
                SearchFilterField::After => format!("received>={trimmed}"),
                SearchFilterField::LargerThan => format!("size>{trimmed}"),
                SearchFilterField::SmallerThan => format!("size<{trimmed}"),
                SearchFilterField::Category | SearchFilterField::Label => {
                    format!("category:{trimmed}")
                }
            }
        }
    }
}

fn is_falsy_flag(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "false" | "0" | "no" | "off"
    )
}

fn escape_odata_str(raw: &str) -> String {
    raw.replace('\'', "''")
}

fn escape_kql(raw: &str) -> String {
    raw.replace('"', "\\\"")
}

fn normalize_odata_timestamp(raw: &str) -> String {
    if raw.contains('T') {
        raw.to_owned()
    } else {
        format!("{raw}T00:00:00Z")
    }
}
