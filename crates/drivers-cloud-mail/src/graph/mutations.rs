//! Microsoft Graph message mutations (`PATCH`, `POST /move`, `DELETE`),
//! draft create/update, and `VerifiedOutbound`-guarded `POST /sendMail` (plus
//! large-draft `> 3 MiB` upload session + `POST /send`).

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use core_model::Keyword;
use engine::{
    DraftUploadResult, DriverCtx, DriverError, DriverResult, MessageMutation, RawMimePayload,
    SendResult, VerifiedOutbound,
};
use reqwest::Method;
use runtime_net::TokenRefreshBackend;
use serde::Deserialize;

use crate::common::{encode_path_segment, ensure_auto_submitted_header, require_non_empty_segment};
use crate::graph::client::{GraphClient, GraphRequestOptions};

pub use super::search::{GraphSearchPlan, server_search, translate_graph_search_query};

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
    let msg_id = require_non_empty_segment("Microsoft Graph message", remote_id)?;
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
        let path = format!("messages/{}", encode_path_segment(msg_id));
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
                msg_id,
            )
            .await?;
    }

    if let Some(dest_folder) = mutation
        .add_remote_containers
        .iter()
        .find(|c| !c.trim().is_empty())
    {
        let move_path = format!("messages/{}/move", encode_path_segment(msg_id));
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
                msg_id,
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
        let folder_id =
            require_non_empty_segment("Microsoft Graph mail folder", remote_container_id)?;
        format!("mailFolders/{}/messages", encode_path_segment(folder_id))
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
    let msg_id = require_non_empty_segment("Microsoft Graph message", remote_id)?;
    let path = format!("messages/{}", encode_path_segment(msg_id));
    let url = client.mailbox_url(&path, &[])?;
    let opts = GraphRequestOptions::default();
    match client
        .request_empty(ctx, Method::DELETE, &url, None, &opts, "message", msg_id)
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
/// compile-time [`VerifiedOutbound<RawMimePayload>`] witness and stamping
/// `Auto-Submitted: auto-generated` when `outbound.stamp_auto_submitted()` is true.
pub async fn send_raw<B: TokenRefreshBackend>(
    client: &GraphClient<B>,
    ctx: &DriverCtx,
    outbound: VerifiedOutbound<RawMimePayload>,
) -> DriverResult<SendResult> {
    let stamp = outbound.stamp_auto_submitted();
    let payload = outbound.into_payload();
    send_payload(client, ctx, payload, stamp).await
}

/// Internal verified-send dispatcher supporting both:
/// - `<= simple_send_limit_bytes` (default 3 MiB): direct MIME `POST {prefix}/sendMail`
///   with `Content-Type: text/plain` base64 MIME body.
/// - `> simple_send_limit_bytes`: create draft -> attachment upload session -> `POST /messages/{id}/send`.
pub(crate) async fn send_payload<B: TokenRefreshBackend>(
    client: &GraphClient<B>,
    ctx: &DriverCtx,
    mut payload: RawMimePayload,
    stamp_auto_submitted: bool,
) -> DriverResult<SendResult> {
    if stamp_auto_submitted {
        payload.raw_mime = ensure_auto_submitted_header(payload.raw_mime);
    }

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

    send_large_via_draft_session(client, ctx, &payload).await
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

    let draft_id = require_non_empty_segment("Microsoft Graph draft", &draft.id)?;
    // Steps 2 & 3: Open upload session and stream chunks; clean up orphaned draft if pre-send fails.
    if let Err(err) = upload_large_draft_attachment(client, ctx, draft_id, &payload.raw_mime).await
    {
        let _ = delete_draft(client, ctx, draft_id).await;
        return Err(err);
    }

    // Step 4: Dispatch draft via POST /messages/{draft_id}/send (non-idempotent -> AmbiguousSend safe).
    let send_path = format!("messages/{}/send", encode_path_segment(draft_id));
    let send_url = client.mailbox_url(&send_path, &[])?;
    client.execute_send(ctx, &send_url, None, None).await?;

    Ok(SendResult {
        remote_message_id: Some(draft.id),
        remote_submission_id: None,
        held_until: None,
        sent_copy_filed: true,
    })
}

async fn upload_large_draft_attachment<B: TokenRefreshBackend>(
    client: &GraphClient<B>,
    ctx: &DriverCtx,
    draft_id: &str,
    raw_mime: &Bytes,
) -> DriverResult<()> {
    let total_size = raw_mime.len();
    let session_path = format!(
        "messages/{}/attachments/createUploadSession",
        encode_path_segment(draft_id)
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

    let json_opts = GraphRequestOptions {
        content_type: Some("application/json"),
        ..GraphRequestOptions::default()
    };
    let session: GraphUploadSessionResponse = client
        .request_json(
            ctx,
            Method::POST,
            &session_url,
            Some(Bytes::from(session_body)),
            &json_opts,
            "upload_session",
            draft_id,
        )
        .await?;

    let upload_url = client.parse_odata_link(&session.upload_url)?;
    let chunk_size = client.config().simple_send_limit_bytes.max(1);
    let mut offset = 0usize;
    while offset < total_size {
        let end_exclusive = (offset + chunk_size).min(total_size);
        let chunk = raw_mime.slice(offset..end_exclusive);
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
                draft_id,
            )
            .await?;
        offset = end_exclusive;
    }
    Ok(())
}
