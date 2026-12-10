//! RFC 8621 delta synchronization (`Mailbox/changes` + `Email/changes` with
//! `cannotCalculateChanges` fallback), chunked `Email/get`, `bodyStructure`/
//! `textBody`/`htmlBody`/`attachments` mapping, and blob download streaming.

use std::collections::BTreeSet;

use bytes::Bytes;
use engine::{BoxAsyncRead, DriverCtx, DriverError, DriverResult, SyncBatch};
use serde::Deserialize;

use crate::client::{Invocation, JmapClient, JmapResponse};
pub use crate::email_model::{
    DEFAULT_EMAIL_SYNC_PROPERTIES, JmapBodyPart, JmapBodyValue, JmapDeltaSyncResult, JmapEmail,
    JmapEmailAddress, JmapSyncCheckpoint,
};
pub use crate::mailboxes::{
    JmapMailbox, JmapMailboxRights, create_mailbox, delete_mailbox, derive_container_id,
    fetch_mailboxes, find_mailbox_id_by_role, jmap_role_to_standard, list_containers,
    map_mailboxes_to_containers, standard_role_to_jmap, update_mailbox,
};
use crate::session::{CAPABILITY_CORE, CAPABILITY_MAIL};

/// Hard ceiling on paginated `Email/query` pages during a single full resync to prevent
/// unbounded loops against broken or malicious JMAP servers.
const MAX_QUERY_PAGES: usize = 512;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChangesResponse {
    new_state: String,
    #[serde(default)]
    has_more_changes: bool,
    #[serde(default)]
    created: Vec<String>,
    #[serde(default)]
    updated: Vec<String>,
    #[serde(default)]
    destroyed: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EmailQueryResponse {
    query_state: String,
    ids: Vec<String>,
    #[serde(default)]
    position: u64,
    #[serde(default)]
    total: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EmailGetResponse {
    state: String,
    list: Vec<JmapEmail>,
    #[serde(default)]
    not_found: Vec<String>,
}

/// Runs incremental JMAP delta synchronization (`Mailbox/changes` + `Email/changes`),
/// automatically falling back to a full `Email/query` resync when `checkpoint` is absent
/// or the server returns `cannotCalculateChanges`, and chunking `Email/get` by `maxObjectsInGet`.
pub async fn sync_changes(
    client: &JmapClient,
    ctx: &DriverCtx,
    checkpoint: Option<&str>,
) -> DriverResult<JmapDeltaSyncResult> {
    let (session, account_id) = client.mail_session_and_account(ctx).await?;
    let max_in_get = session.max_objects_in_get();
    let max_calls = session.max_calls_in_request();

    let parsed_cp = checkpoint
        .and_then(JmapSyncCheckpoint::decode)
        .filter(|cp| cp.account_id == account_id);

    let Some(cp) = parsed_cp else {
        return full_resync(client, ctx, &account_id, max_in_get, max_calls).await;
    };

    let mbx_call = Invocation::new(
        "Mailbox/changes",
        serde_json::json!({
            "accountId": account_id,
            "sinceState": cp.mailbox_state
        }),
        "mbx_chg",
    );
    let email_call = Invocation::new(
        "Email/changes",
        serde_json::json!({
            "accountId": account_id,
            "sinceState": cp.email_state,
            "maxChanges": max_in_get
        }),
        "eml_chg",
    );

    let (mbx_resp, email_resp) = if max_calls >= 2 {
        let resp = client
            .call_batch(
                ctx,
                vec![CAPABILITY_CORE.to_owned(), CAPABILITY_MAIL.to_owned()],
                vec![mbx_call, email_call],
            )
            .await?;
        (resp.clone(), resp)
    } else {
        let mbx_resp = client
            .call_batch(
                ctx,
                vec![CAPABILITY_CORE.to_owned(), CAPABILITY_MAIL.to_owned()],
                vec![mbx_call],
            )
            .await?;
        let email_resp = client
            .call_batch(
                ctx,
                vec![CAPABILITY_CORE.to_owned(), CAPABILITY_MAIL.to_owned()],
                vec![email_call],
            )
            .await?;
        (mbx_resp, email_resp)
    };

    let (new_mailbox_state, mailbox_changed) =
        resolve_mailbox_changes(client, ctx, &mbx_resp, &cp.mailbox_state).await?;

    if is_cannot_calculate_changes(&email_resp, "eml_chg") {
        return full_resync(client, ctx, &account_id, max_in_get, max_calls).await;
    }

    let email_chg: ChangesResponse = email_resp.take_method_response("Email/changes", "eml_chg")?;

    // Guard against cyclic / non-advancing `hasMoreChanges` loops.
    if email_chg.has_more_changes
        && (email_chg.new_state.is_empty() || email_chg.new_state == cp.email_state)
    {
        return Err(DriverError::Transient {
            detail: "JMAP Email/changes reported hasMoreChanges without advancing newState"
                .to_owned(),
        });
    }

    let mut fetch_ids = Vec::with_capacity(email_chg.created.len() + email_chg.updated.len());
    let mut seen = BTreeSet::new();
    for id in email_chg.created.iter().chain(email_chg.updated.iter()) {
        if seen.insert(id.as_str()) {
            fetch_ids.push(id.clone());
        }
    }

    let (emails, _) =
        fetch_emails_chunked(client, ctx, &account_id, &fetch_ids, max_in_get, max_calls).await?;

    let next_email_state = if email_chg.new_state.is_empty() {
        cp.email_state
    } else {
        email_chg.new_state
    };
    let next_cp = JmapSyncCheckpoint {
        account_id,
        mailbox_state: new_mailbox_state,
        email_state: next_email_state,
    };
    let encoded_cp = next_cp.encode()?;

    let batch = SyncBatch {
        next_checkpoint: Some(encoded_cp),
        has_more: email_chg.has_more_changes,
        upserted_count: emails.len(),
        deleted_count: email_chg.destroyed.len(),
    };

    Ok(JmapDeltaSyncResult {
        batch,
        checkpoint: next_cp,
        full_resync_triggered: false,
        mailbox_changed,
        created_email_ids: email_chg.created,
        updated_email_ids: email_chg.updated,
        destroyed_email_ids: email_chg.destroyed,
        emails,
    })
}

async fn full_resync(
    client: &JmapClient,
    ctx: &DriverCtx,
    account_id: &str,
    max_in_get: usize,
    max_calls: usize,
) -> DriverResult<JmapDeltaSyncResult> {
    let (_, mailbox_state) = fetch_mailboxes(client, ctx).await?;

    let mut all_ids = Vec::new();
    let mut seen_ids = BTreeSet::new();
    let mut position = 0u64;
    let mut pages = 0usize;
    let page_limit = max_in_get.max(1) as u64;
    let mut last_query_state = None;

    loop {
        if ctx.cancel.is_cancelled() {
            return Err(DriverError::Transient {
                detail: "JMAP full resync cancelled".to_owned(),
            });
        }
        pages = pages.saturating_add(1);
        if pages > MAX_QUERY_PAGES {
            return Err(DriverError::Transient {
                detail: format!(
                    "JMAP Email/query pagination exceeded maximum page bound ({MAX_QUERY_PAGES})"
                ),
            });
        }

        let query_call = Invocation::new(
            "Email/query",
            serde_json::json!({
                "accountId": account_id,
                "sort": [{ "property": "receivedAt", "isAscending": false }],
                "position": position,
                "limit": page_limit,
                "calculateTotal": true
            }),
            "q0",
        );
        let resp = client
            .call_batch(
                ctx,
                vec![CAPABILITY_CORE.to_owned(), CAPABILITY_MAIL.to_owned()],
                vec![query_call],
            )
            .await?;
        let q: EmailQueryResponse = resp.take_method_response("Email/query", "q0")?;
        if !q.query_state.is_empty() {
            last_query_state = Some(q.query_state);
        }
        let page_len = q.ids.len() as u64;
        let mut new_unique = 0usize;
        for id in q.ids {
            if seen_ids.insert(id.clone()) {
                all_ids.push(id);
                new_unique = new_unique.saturating_add(1);
            }
        }
        let next_pos = q.position.saturating_add(page_len);
        let reached_end = page_len == 0
            || page_len < page_limit
            || q.total.is_some_and(|total| next_pos >= total);
        if reached_end {
            break;
        }
        if next_pos <= position {
            return Err(DriverError::Transient {
                detail: format!(
                    "JMAP Email/query pagination did not advance position (cur={position}, returned={}, page_len={page_len})",
                    q.position
                ),
            });
        }
        if new_unique == 0 {
            return Err(DriverError::Transient {
                detail: "JMAP Email/query pagination returned duplicate page without new email IDs"
                    .to_owned(),
            });
        }
        position = next_pos;
    }

    let (emails, email_state_opt) =
        fetch_emails_chunked(client, ctx, account_id, &all_ids, max_in_get, max_calls).await?;

    let email_state = match email_state_opt {
        Some(s) if !s.is_empty() => s,
        _ => {
            let state_call = Invocation::new(
                "Email/get",
                serde_json::json!({
                    "accountId": account_id,
                    "ids": [],
                    "properties": ["id"]
                }),
                "es0",
            );
            let resp = client
                .call_batch(
                    ctx,
                    vec![CAPABILITY_CORE.to_owned(), CAPABILITY_MAIL.to_owned()],
                    vec![state_call],
                )
                .await?;
            let parsed: EmailGetResponse = resp.take_method_response("Email/get", "es0")?;
            if parsed.state.is_empty() {
                last_query_state.unwrap_or_default()
            } else {
                parsed.state
            }
        }
    };

    let next_cp = JmapSyncCheckpoint {
        account_id: account_id.to_owned(),
        mailbox_state,
        email_state,
    };
    let encoded_cp = next_cp.encode()?;
    let batch = SyncBatch {
        next_checkpoint: Some(encoded_cp),
        has_more: false,
        upserted_count: emails.len(),
        deleted_count: 0,
    };

    Ok(JmapDeltaSyncResult {
        batch,
        checkpoint: next_cp,
        full_resync_triggered: true,
        mailbox_changed: true,
        created_email_ids: all_ids,
        updated_email_ids: Vec::new(),
        destroyed_email_ids: Vec::new(),
        emails,
    })
}

/// Fetches full RFC 8621 email objects chunked by `max_objects_in_get` and grouped into
/// batches respecting `max_calls_in_request`.
pub async fn fetch_emails_chunked(
    client: &JmapClient,
    ctx: &DriverCtx,
    account_id: &str,
    ids: &[String],
    max_objects_in_get: usize,
    max_calls_in_request: usize,
) -> DriverResult<(Vec<JmapEmail>, Option<String>)> {
    if ids.is_empty() {
        return Ok((Vec::new(), None));
    }

    let chunk_size = max_objects_in_get.max(1);
    let batch_calls_cap = max_calls_in_request.max(1);
    let chunks: Vec<&[String]> = ids.chunks(chunk_size).collect();
    let mut all_emails = Vec::with_capacity(ids.len());
    let mut latest_state: Option<String> = None;

    for call_group in chunks.chunks(batch_calls_cap) {
        let mut invocations = Vec::with_capacity(call_group.len());
        for (idx, chunk) in call_group.iter().enumerate() {
            invocations.push(Invocation::new(
                "Email/get",
                serde_json::json!({
                    "accountId": account_id,
                    "ids": chunk,
                    "properties": DEFAULT_EMAIL_SYNC_PROPERTIES,
                    "fetchTextBodyValues": true,
                    "fetchHTMLBodyValues": true,
                    "maxBodyValueBytes": 1_048_576
                }),
                format!("eg{idx}"),
            ));
        }

        let resp = client
            .call_batch(
                ctx,
                vec![CAPABILITY_CORE.to_owned(), CAPABILITY_MAIL.to_owned()],
                invocations,
            )
            .await?;

        for idx in 0..call_group.len() {
            let call_id = format!("eg{idx}");
            let parsed: EmailGetResponse = resp.take_method_response("Email/get", &call_id)?;
            if !parsed.state.is_empty() {
                latest_state = Some(parsed.state);
            }
            all_emails.extend(parsed.list);
        }
    }

    Ok((all_emails, latest_state))
}

async fn fetch_single_email(
    client: &JmapClient,
    ctx: &DriverCtx,
    account_id: &str,
    remote_id: &str,
    properties: &[&str],
    call_id: &str,
) -> DriverResult<JmapEmail> {
    let call = Invocation::new(
        "Email/get",
        serde_json::json!({
            "accountId": account_id,
            "ids": [remote_id],
            "properties": properties
        }),
        call_id,
    );
    let resp = client
        .call_batch(
            ctx,
            vec![CAPABILITY_CORE.to_owned(), CAPABILITY_MAIL.to_owned()],
            vec![call],
        )
        .await?;
    let parsed: EmailGetResponse = resp.take_method_response("Email/get", call_id)?;
    if parsed.not_found.iter().any(|id| id == remote_id) {
        return Err(DriverError::NotFound {
            resource: "message",
            id: remote_id.to_owned(),
        });
    }
    parsed
        .list
        .into_iter()
        .find(|e| e.id == remote_id)
        .ok_or_else(|| DriverError::NotFound {
            resource: "message",
            id: remote_id.to_owned(),
        })
}

/// Fetches the raw RFC 5322 bytes of a message by looking up its `blobId` via `Email/get`
/// and downloading through the session `downloadUrl` template.
pub async fn fetch_raw_message(
    client: &JmapClient,
    ctx: &DriverCtx,
    remote_id: &str,
) -> DriverResult<Bytes> {
    let (_session, account_id) = client.mail_session_and_account(ctx).await?;
    let email = fetch_single_email(
        client,
        ctx,
        &account_id,
        remote_id,
        &["id", "blobId"],
        "raw0",
    )
    .await?;
    if email.blob_id.is_empty() {
        return Err(DriverError::NotFound {
            resource: "blob",
            id: remote_id.to_owned(),
        });
    }
    client
        .download_blob_bytes(
            ctx,
            &account_id,
            &email.blob_id,
            "message.eml",
            "message/rfc822",
        )
        .await
}

/// Streams a single attachment or MIME body part via `Email/get` + `downloadUrl`.
pub async fn fetch_attachment_stream(
    client: &JmapClient,
    ctx: &DriverCtx,
    remote_message_id: &str,
    part_id: &str,
) -> DriverResult<BoxAsyncRead> {
    let (_session, account_id) = client.mail_session_and_account(ctx).await?;
    let email = fetch_single_email(
        client,
        ctx,
        &account_id,
        remote_message_id,
        &["id", "attachments", "bodyStructure", "textBody", "htmlBody"],
        "att0",
    )
    .await?;
    let Some((blob_id, name, content_type)) = email.resolve_part_blob(part_id) else {
        return Err(DriverError::NotFound {
            resource: "attachment",
            id: format!("{remote_message_id}:{part_id}"),
        });
    };
    client
        .download_blob_stream(ctx, &account_id, &blob_id, &name, &content_type)
        .await
}

async fn resolve_mailbox_changes(
    client: &JmapClient,
    ctx: &DriverCtx,
    mbx_resp: &JmapResponse,
    previous_state: &str,
) -> DriverResult<(String, bool)> {
    if is_cannot_calculate_changes(mbx_resp, "mbx_chg") {
        let (_, fresh_state) = fetch_mailboxes(client, ctx).await?;
        return Ok((fresh_state, true));
    }
    let mbx_chg: ChangesResponse = mbx_resp.take_method_response("Mailbox/changes", "mbx_chg")?;
    if mbx_chg.has_more_changes {
        let (_, fresh_state) = fetch_mailboxes(client, ctx).await?;
        return Ok((fresh_state, true));
    }
    let changed = !mbx_chg.created.is_empty()
        || !mbx_chg.updated.is_empty()
        || !mbx_chg.destroyed.is_empty()
        || mbx_chg.new_state != previous_state;
    let state = if mbx_chg.new_state.is_empty() {
        previous_state.to_owned()
    } else {
        mbx_chg.new_state
    };
    Ok((state, changed))
}

fn is_cannot_calculate_changes(resp: &JmapResponse, call_id: &str) -> bool {
    resp.find_call(call_id).is_some_and(|inv| {
        inv.name() == "error"
            && inv.args().get("type").and_then(serde_json::Value::as_str)
                == Some("cannotCalculateChanges")
    })
}
