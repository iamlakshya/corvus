//! Gmail REST message mutations, draft lifecycle (`drafts.create`/`update`/`delete`/`send`),
//! `VerifiedOutbound`-guarded `messages/send`, and `SearchQueryAst -> q=` search translation.

use std::collections::BTreeSet;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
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
use crate::gmail::{GmailClient, GmailQuotaCost};

#[derive(Debug, Deserialize)]
struct GmailMessageIdResponse {
    id: String,
    #[serde(rename = "threadId", default)]
    #[allow(dead_code)]
    thread_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GmailDraftResponse {
    id: String,
    #[serde(default)]
    message: Option<GmailDraftMessageMeta>,
}

#[derive(Debug, Deserialize)]
struct GmailDraftMessageMeta {
    #[serde(default)]
    id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GmailSearchResponse {
    #[serde(default)]
    messages: Vec<GmailMessageIdResponse>,
}

/// Applies container label additions/removals and keyword mutations to a Gmail message
/// via `messages.modify` (5 quota units), inverting Gmail's negative `UNREAD` label cleanly.
pub async fn mutate_message<B: TokenRefreshBackend>(
    client: &GmailClient<B>,
    ctx: &DriverCtx,
    remote_id: &str,
    mutation: &MessageMutation,
) -> DriverResult<()> {
    let mut add_labels: BTreeSet<String> = BTreeSet::new();
    let mut remove_labels: BTreeSet<String> = BTreeSet::new();

    for c in &mutation.add_remote_containers {
        if !c.is_empty() {
            add_labels.insert(c.clone());
        }
    }
    for c in &mutation.remove_remote_containers {
        if !c.is_empty() {
            remove_labels.insert(c.clone());
        }
    }

    for kw in &mutation.add_keywords {
        match kw {
            // Positive Keyword::Seen removes Gmail's negative UNREAD label.
            Keyword::Seen => {
                remove_labels.insert("UNREAD".to_owned());
            }
            Keyword::Flagged => {
                add_labels.insert("STARRED".to_owned());
            }
            Keyword::Junk => {
                add_labels.insert("SPAM".to_owned());
            }
            Keyword::Draft => {
                add_labels.insert("DRAFT".to_owned());
            }
            Keyword::Answered | Keyword::Forwarded => {}
            Keyword::Custom(tag) if !tag.is_empty() => {
                add_labels.insert(tag.clone());
            }
            Keyword::Custom(_) => {}
        }
    }

    for kw in &mutation.remove_keywords {
        match kw {
            // Removing Keyword::Seen restores Gmail's UNREAD label.
            Keyword::Seen => {
                add_labels.insert("UNREAD".to_owned());
            }
            Keyword::Flagged => {
                remove_labels.insert("STARRED".to_owned());
            }
            Keyword::Junk => {
                remove_labels.insert("SPAM".to_owned());
            }
            Keyword::Draft => {
                remove_labels.insert("DRAFT".to_owned());
            }
            Keyword::Answered | Keyword::Forwarded => {}
            Keyword::Custom(tag) if !tag.is_empty() => {
                remove_labels.insert(tag.clone());
            }
            Keyword::Custom(_) => {}
        }
    }

    // Avoid sending contradictory add+remove of the same label ID.
    for id in add_labels.clone() {
        remove_labels.remove(&id);
    }

    if add_labels.is_empty() && remove_labels.is_empty() {
        return Ok(());
    }

    let body = serde_json::json!({
        "addLabelIds": add_labels.into_iter().collect::<Vec<_>>(),
        "removeLabelIds": remove_labels.into_iter().collect::<Vec<_>>(),
    });

    let path = format!("messages/{}/modify", encode_path_segment(remote_id));
    let url = client.user_url(&path, &[])?;
    client
        .request_empty(
            ctx,
            Method::POST,
            &url,
            Some(&body),
            GmailQuotaCost::MESSAGES_MODIFY,
            false,
            "message",
            remote_id,
        )
        .await
}

/// Inserts a raw RFC 5322 message directly into Gmail via `messages.insert` (25 quota units).
pub async fn append_raw_message<B: TokenRefreshBackend>(
    client: &GmailClient<B>,
    ctx: &DriverCtx,
    remote_container_id: &str,
    raw_mime: Bytes,
    keywords: &[Keyword],
) -> DriverResult<String> {
    let mut label_ids: BTreeSet<String> = BTreeSet::new();
    if !remote_container_id.is_empty() {
        label_ids.insert(remote_container_id.to_owned());
    }

    let is_seen = keywords.iter().any(|k| matches!(k, Keyword::Seen));
    if !is_seen {
        label_ids.insert("UNREAD".to_owned());
    }
    for kw in keywords {
        match kw {
            Keyword::Flagged => {
                label_ids.insert("STARRED".to_owned());
            }
            Keyword::Junk => {
                label_ids.insert("SPAM".to_owned());
            }
            Keyword::Draft => {
                label_ids.insert("DRAFT".to_owned());
            }
            Keyword::Custom(tag) if !tag.is_empty() => {
                label_ids.insert(tag.clone());
            }
            Keyword::Seen | Keyword::Answered | Keyword::Forwarded | Keyword::Custom(_) => {}
        }
    }

    let body = serde_json::json!({
        "raw": URL_SAFE_NO_PAD.encode(&raw_mime),
        "labelIds": label_ids.into_iter().collect::<Vec<_>>(),
    });

    let url = client.user_url("messages", &[])?;
    let resp: GmailMessageIdResponse = client
        .request_json(
            ctx,
            Method::POST,
            &url,
            Some(&body),
            GmailQuotaCost::MESSAGES_INSERT,
            false,
            "message",
            "insert",
        )
        .await?;
    Ok(resp.id)
}

/// Permanently deletes a message via `messages.delete` (10 quota units).
pub async fn purge_message<B: TokenRefreshBackend>(
    client: &GmailClient<B>,
    ctx: &DriverCtx,
    remote_id: &str,
) -> DriverResult<()> {
    let path = format!("messages/{}", encode_path_segment(remote_id));
    let url = client.user_url(&path, &[])?;
    match client
        .request_empty(
            ctx,
            Method::DELETE,
            &url,
            None,
            GmailQuotaCost::MESSAGES_DELETE,
            false,
            "message",
            remote_id,
        )
        .await
    {
        Ok(()) | Err(DriverError::NotFound { .. }) => Ok(()),
        Err(err) => Err(err),
    }
}

/// Creates (`drafts.create`, 10 units) or updates (`drafts.update`, 15 units) a Gmail draft.
///
/// If updating `existing_remote_id` returns `404` (e.g. rotated or discarded on another client),
/// seamlessly creates a fresh draft so draft syncing never wedges.
pub async fn upsert_draft<B: TokenRefreshBackend>(
    client: &GmailClient<B>,
    ctx: &DriverCtx,
    existing_remote_id: Option<&str>,
    raw_mime: Bytes,
) -> DriverResult<DraftUploadResult> {
    let encoded_raw = URL_SAFE_NO_PAD.encode(&raw_mime);
    let body = serde_json::json!({
        "message": {
            "raw": encoded_raw,
        }
    });

    if let Some(draft_id) = existing_remote_id.filter(|id| !id.trim().is_empty()) {
        let path = format!("drafts/{}", encode_path_segment(draft_id));
        let url = client.user_url(&path, &[])?;
        let res: Result<GmailDraftResponse, DriverError> = client
            .request_json(
                ctx,
                Method::PUT,
                &url,
                Some(&body),
                GmailQuotaCost::DRAFTS_UPDATE,
                false,
                "draft",
                draft_id,
            )
            .await;
        match res {
            Ok(updated) => {
                return Ok(DraftUploadResult {
                    remote_id: updated.id,
                    etag_or_modseq: updated.message.and_then(|m| m.id),
                });
            }
            Err(DriverError::NotFound { .. }) => {
                // Fall through to create a fresh draft.
            }
            Err(err) => return Err(err),
        }
    }

    let url = client.user_url("drafts", &[])?;
    let created: GmailDraftResponse = client
        .request_json(
            ctx,
            Method::POST,
            &url,
            Some(&body),
            GmailQuotaCost::DRAFTS_CREATE,
            false,
            "draft",
            "create",
        )
        .await?;

    Ok(DraftUploadResult {
        remote_id: created.id,
        etag_or_modseq: created.message.and_then(|m| m.id),
    })
}

/// Deletes a Gmail draft via `drafts.delete` (10 quota units), tolerating `404` idempotently.
pub async fn delete_draft<B: TokenRefreshBackend>(
    client: &GmailClient<B>,
    ctx: &DriverCtx,
    remote_id: &str,
) -> DriverResult<()> {
    let path = format!("drafts/{}", encode_path_segment(remote_id));
    let url = client.user_url(&path, &[])?;
    match client
        .request_empty(
            ctx,
            Method::DELETE,
            &url,
            None,
            GmailQuotaCost::DRAFTS_DELETE,
            false,
            "draft",
            remote_id,
        )
        .await
    {
        Ok(()) | Err(DriverError::NotFound { .. }) => Ok(()),
        Err(err) => Err(err),
    }
}

/// Dispatches an outbound message via `messages.send` (100 quota units), strictly consuming
/// a compile-time [`VerifiedOutbound<RawMimePayload>`] witness.
pub async fn send_raw<B: TokenRefreshBackend>(
    client: &GmailClient<B>,
    ctx: &DriverCtx,
    outbound: VerifiedOutbound<RawMimePayload>,
) -> DriverResult<SendResult> {
    let payload = outbound.into_payload();
    send_payload(client, ctx, &payload).await
}

/// Internal verified-send dispatcher shared by `send_raw` and `send_submission`.
pub(crate) async fn send_payload<B: TokenRefreshBackend>(
    client: &GmailClient<B>,
    ctx: &DriverCtx,
    payload: &RawMimePayload,
) -> DriverResult<SendResult> {
    let mut body = serde_json::json!({
        "raw": URL_SAFE_NO_PAD.encode(&payload.raw_mime),
    });
    if let Some(thread_id) = payload
        .thread_hint
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        body["threadId"] = serde_json::Value::String(thread_id.to_owned());
    }

    let url = client.user_url("messages/send", &[])?;
    let resp: GmailMessageIdResponse = client
        .execute_send(ctx, &url, &body, GmailQuotaCost::MESSAGES_SEND)
        .await?;

    Ok(SendResult {
        remote_message_id: Some(resp.id),
        remote_submission_id: None,
        held_until: None,
        // Gmail automatically files a copy into the SENT system label (`AutoFiledByServer`).
        sent_copy_filed: true,
    })
}

/// Dispatches an existing Gmail draft via `drafts.send` (100 quota units), strictly
/// consuming a [`VerifiedOutbound<RawMimePayload>`] witness.
pub async fn send_draft<B: TokenRefreshBackend>(
    client: &GmailClient<B>,
    ctx: &DriverCtx,
    draft_id: &str,
    outbound: VerifiedOutbound<RawMimePayload>,
) -> DriverResult<SendResult> {
    let payload = outbound.into_payload();
    let mut msg = serde_json::json!({
        "raw": URL_SAFE_NO_PAD.encode(&payload.raw_mime),
    });
    if let Some(thread_id) = payload
        .thread_hint
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        msg["threadId"] = serde_json::Value::String(thread_id.to_owned());
    }

    let body = serde_json::json!({
        "id": draft_id,
        "message": msg,
    });
    let url = client.user_url("drafts/send", &[])?;
    let resp: GmailMessageIdResponse = client
        .execute_send(ctx, &url, &body, GmailQuotaCost::DRAFTS_SEND)
        .await?;

    Ok(SendResult {
        remote_message_id: Some(resp.id),
        remote_submission_id: None,
        held_until: None,
        sent_copy_filed: true,
    })
}

/// Executes a remote server search via Gmail `users.messages.list?q=...` (5 quota units).
pub async fn server_search<B: TokenRefreshBackend>(
    client: &GmailClient<B>,
    ctx: &DriverCtx,
    query: &SearchQueryAst,
) -> DriverResult<Vec<String>> {
    let q = translate_gmail_search_query(query);
    let max_results = query.limit.clamp(1, 500).to_string();

    let mut params: Vec<(&str, &str)> = vec![("maxResults", &max_results)];
    if !q.is_empty() {
        params.push(("q", &q));
    }
    if query.include_spam_trash {
        params.push(("includeSpamTrash", "true"));
    }

    let url = client.user_url("messages", &params)?;
    let resp: GmailSearchResponse = client
        .request_json(
            ctx,
            Method::GET,
            &url,
            None,
            GmailQuotaCost::MESSAGES_LIST,
            false,
            "search",
            &q,
        )
        .await?;

    Ok(resp.messages.into_iter().map(|m| m.id).collect())
}

/// Translates a canonical [`SearchQueryAst`] into Gmail REST `q=` search syntax.
#[must_use]
pub fn translate_gmail_search_query(query: &SearchQueryAst) -> String {
    if let Some(ref expr) = query.expr {
        let translated = translate_expr(expr);
        if !translated.is_empty() {
            return translated;
        }
    }
    query.raw_query.trim().to_owned()
}

fn translate_expr(expr: &SearchExpr) -> String {
    match expr {
        SearchExpr::And { children } => {
            let parts: Vec<String> = children
                .iter()
                .map(translate_expr)
                .filter(|p| !p.is_empty())
                .collect();
            parts.join(" ")
        }
        SearchExpr::Or { children } => {
            let parts: Vec<String> = children
                .iter()
                .map(translate_expr)
                .filter(|p| !p.is_empty())
                .collect();
            match parts.len() {
                0 => String::new(),
                1 => parts[0].clone(),
                _ => format!("({})", parts.join(" OR ")),
            }
        }
        SearchExpr::Not { child } => {
            let inner = translate_expr(child);
            if inner.is_empty() {
                String::new()
            } else if inner.contains(' ') && !(inner.starts_with('(') && inner.ends_with(')')) {
                format!("-({inner})")
            } else {
                format!("-{inner}")
            }
        }
        SearchExpr::Term { value } => format_gmail_token(value),
        SearchExpr::Phrase { value } => format_gmail_phrase(value),
        SearchExpr::Filter { field, value } => translate_filter(*field, value),
    }
}

fn translate_filter(field: SearchFilterField, value: &str) -> String {
    let trimmed = value.trim();
    match field {
        SearchFilterField::From => format!("from:{}", format_gmail_token(trimmed)),
        SearchFilterField::To => format!("to:{}", format_gmail_token(trimmed)),
        SearchFilterField::Cc => format!("cc:{}", format_gmail_token(trimmed)),
        SearchFilterField::Subject => format!("subject:{}", format_gmail_token(trimmed)),
        SearchFilterField::Container => format!("in:{}", format_gmail_token(trimmed)),
        SearchFilterField::Label => format!("label:{}", format_gmail_token(trimmed)),
        SearchFilterField::HasAttachment => {
            if is_falsy_flag(trimmed) {
                "-has:attachment".to_owned()
            } else {
                "has:attachment".to_owned()
            }
        }
        SearchFilterField::Filename => format!("filename:{}", format_gmail_token(trimmed)),
        SearchFilterField::IsUnread => {
            if is_falsy_flag(trimmed) {
                "is:read".to_owned()
            } else {
                "is:unread".to_owned()
            }
        }
        SearchFilterField::IsStarred => {
            if is_falsy_flag(trimmed) {
                "-is:starred".to_owned()
            } else {
                "is:starred".to_owned()
            }
        }
        SearchFilterField::Before => format!("before:{}", format_gmail_token(trimmed)),
        SearchFilterField::After => format!("after:{}", format_gmail_token(trimmed)),
        SearchFilterField::LargerThan => format!("larger:{}", format_gmail_token(trimmed)),
        SearchFilterField::SmallerThan => format!("smaller:{}", format_gmail_token(trimmed)),
        SearchFilterField::Category => format!("category:{}", format_gmail_token(trimmed)),
        // Account/Profile scoping is enforced locally by the engine, not inside Gmail q=.
        SearchFilterField::Account | SearchFilterField::Profile => String::new(),
    }
}

fn is_falsy_flag(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "false" | "0" | "no" | "off"
    )
}

fn format_gmail_token(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.chars().any(char::is_whitespace) {
        format_gmail_phrase(trimmed)
    } else {
        trimmed.to_owned()
    }
}

fn format_gmail_phrase(raw: &str) -> String {
    let escaped = raw.trim().replace('"', "\\\"");
    if escaped.is_empty() {
        String::new()
    } else {
        format!("\"{escaped}\"")
    }
}
