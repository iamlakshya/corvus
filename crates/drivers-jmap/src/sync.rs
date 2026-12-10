//! RFC 8621 delta synchronization (`Mailbox/changes` + `Email/changes` with
//! `cannotCalculateChanges` fallback), chunked `Email/get`, `bodyStructure`/
//! `textBody`/`htmlBody`/`attachments` mapping, and blob download streaming.

use std::collections::{BTreeMap, BTreeSet};

use bytes::Bytes;
use chrono::{DateTime, Utc};
use core_model::{EmailAddress, Keyword};
use engine::{BoxAsyncRead, DriverCtx, DriverError, DriverResult, SyncBatch};
use serde::{Deserialize, Serialize};

use crate::client::{Invocation, JmapClient, JmapResponse};
pub use crate::mailboxes::{
    JmapMailbox, JmapMailboxRights, create_mailbox, delete_mailbox, derive_container_id,
    fetch_mailboxes, find_mailbox_id_by_role, jmap_role_to_standard, list_containers,
    map_mailboxes_to_containers, standard_role_to_jmap, update_mailbox,
};
use crate::session::{CAPABILITY_CORE, CAPABILITY_MAIL};

/// Default RFC 8621 properties fetched during batched `Email/get` synchronization.
pub const DEFAULT_EMAIL_SYNC_PROPERTIES: &[&str] = &[
    "id",
    "blobId",
    "threadId",
    "mailboxIds",
    "keywords",
    "size",
    "receivedAt",
    "messageId",
    "inReplyTo",
    "references",
    "sender",
    "from",
    "to",
    "cc",
    "bcc",
    "replyTo",
    "subject",
    "sentAt",
    "hasAttachment",
    "preview",
    "bodyStructure",
    "textBody",
    "htmlBody",
    "attachments",
    "bodyValues",
];

/// Serialized sync cursor persisted in [`SyncBatch::next_checkpoint`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JmapSyncCheckpoint {
    pub account_id: String,
    pub mailbox_state: String,
    pub email_state: String,
}

impl JmapSyncCheckpoint {
    /// Serializes this checkpoint to a compact JSON string.
    pub fn encode(&self) -> DriverResult<String> {
        serde_json::to_string(self).map_err(|err| DriverError::InvalidInput {
            detail: format!("failed to serialize JMAP sync checkpoint: {err}"),
        })
    }

    /// Parses a checkpoint string previously emitted by [`Self::encode`].
    #[must_use]
    pub fn decode(raw: &str) -> Option<Self> {
        serde_json::from_str(raw).ok()
    }
}

/// RFC 8621 EmailAddress object (`{ name, email }`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JmapEmailAddress {
    #[serde(default)]
    pub name: Option<String>,
    pub email: String,
}

impl From<JmapEmailAddress> for EmailAddress {
    fn from(value: JmapEmailAddress) -> Self {
        Self {
            name: value.name,
            address: value.email,
        }
    }
}

/// RFC 8621 Section 4.1.4 recursive `EmailBodyPart` descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JmapBodyPart {
    #[serde(default)]
    pub part_id: Option<String>,
    #[serde(default)]
    pub blob_id: Option<String>,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(rename = "type", default)]
    pub content_type: String,
    #[serde(default)]
    pub charset: Option<String>,
    #[serde(default)]
    pub disposition: Option<String>,
    #[serde(default)]
    pub cid: Option<String>,
    #[serde(default)]
    pub location: Option<String>,
    #[serde(default)]
    pub language: Option<Vec<String>>,
    #[serde(default)]
    pub sub_parts: Option<Vec<JmapBodyPart>>,
}

impl JmapBodyPart {
    /// Recursively searches this body part tree for a part matching `part_id` (or `blob_id`).
    #[must_use]
    pub fn find_by_part_or_blob<'a>(&'a self, target: &str) -> Option<&'a JmapBodyPart> {
        if self.part_id.as_deref() == Some(target) || self.blob_id.as_deref() == Some(target) {
            return Some(self);
        }
        if let Some(children) = &self.sub_parts {
            for child in children {
                if let Some(found) = child.find_by_part_or_blob(target) {
                    return Some(found);
                }
            }
        }
        None
    }
}

/// RFC 8621 Section 4.1.4 `EmailBodyValue` text payload.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JmapBodyValue {
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub is_encoding_problem: bool,
    #[serde(default)]
    pub is_truncated: bool,
}

/// RFC 8621 Section 4.1 Email object with MIME structure and attachments.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JmapEmail {
    pub id: String,
    #[serde(default)]
    pub blob_id: String,
    #[serde(default)]
    pub thread_id: String,
    #[serde(default)]
    pub mailbox_ids: BTreeMap<String, bool>,
    #[serde(default)]
    pub keywords: BTreeMap<String, bool>,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub received_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub message_id: Option<Vec<String>>,
    #[serde(default)]
    pub in_reply_to: Option<Vec<String>>,
    #[serde(default)]
    pub references: Option<Vec<String>>,
    #[serde(default)]
    pub sender: Option<Vec<JmapEmailAddress>>,
    #[serde(default)]
    pub from: Option<Vec<JmapEmailAddress>>,
    #[serde(default)]
    pub to: Option<Vec<JmapEmailAddress>>,
    #[serde(default)]
    pub cc: Option<Vec<JmapEmailAddress>>,
    #[serde(default)]
    pub bcc: Option<Vec<JmapEmailAddress>>,
    #[serde(default)]
    pub reply_to: Option<Vec<JmapEmailAddress>>,
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default)]
    pub sent_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub has_attachment: bool,
    #[serde(default)]
    pub preview: Option<String>,
    #[serde(default)]
    pub body_structure: Option<JmapBodyPart>,
    #[serde(default)]
    pub text_body: Vec<JmapBodyPart>,
    #[serde(default)]
    pub html_body: Vec<JmapBodyPart>,
    #[serde(default)]
    pub attachments: Vec<JmapBodyPart>,
    #[serde(default)]
    pub body_values: BTreeMap<String, JmapBodyValue>,
}

impl JmapEmail {
    /// Returns active normalized [`Keyword`]s where the JMAP keyword map value is `true`.
    #[must_use]
    pub fn normalized_keywords(&self) -> Vec<Keyword> {
        self.keywords
            .iter()
            .filter(|&(_, &enabled)| enabled)
            .map(|(k, _)| Keyword::parse_normalized(k))
            .collect()
    }

    /// Returns active remote mailbox IDs where `mailboxIds[id] == true`.
    #[must_use]
    pub fn active_mailbox_ids(&self) -> Vec<&str> {
        self.mailbox_ids
            .iter()
            .filter(|&(_, &present)| present)
            .map(|(id, _)| id.as_str())
            .collect()
    }

    /// Finds the `(blob_id, filename, content_type)` for a given `part_id` (or direct `blob_id`)
    /// across `attachments`, `textBody`, `htmlBody`, and `bodyStructure`.
    #[must_use]
    pub fn resolve_part_blob(&self, part_id: &str) -> Option<(String, String, String)> {
        let candidate = self
            .attachments
            .iter()
            .chain(self.text_body.iter())
            .chain(self.html_body.iter())
            .find_map(|part| part.find_by_part_or_blob(part_id))
            .or_else(|| {
                self.body_structure
                    .as_ref()
                    .and_then(|root| root.find_by_part_or_blob(part_id))
            })?;

        let blob_id = candidate.blob_id.as_ref()?.clone();
        let name = candidate
            .name
            .clone()
            .unwrap_or_else(|| format!("part-{part_id}"));
        let content_type = if candidate.content_type.is_empty() {
            "application/octet-stream".to_owned()
        } else {
            candidate.content_type.clone()
        };
        Some((blob_id, name, content_type))
    }
}

/// Rich output of [`sync_changes`] including both the canonical [`SyncBatch`] summary
/// and the decoded JMAP entities/deltas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JmapDeltaSyncResult {
    pub batch: SyncBatch,
    pub checkpoint: JmapSyncCheckpoint,
    pub full_resync_triggered: bool,
    pub mailbox_changed: bool,
    pub created_email_ids: Vec<String>,
    pub updated_email_ids: Vec<String>,
    pub destroyed_email_ids: Vec<String>,
    pub emails: Vec<JmapEmail>,
}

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

    let resp = client
        .call_batch(
            ctx,
            vec![CAPABILITY_CORE.to_owned(), CAPABILITY_MAIL.to_owned()],
            vec![mbx_call, email_call],
        )
        .await?;

    let (new_mailbox_state, mailbox_changed) = if is_cannot_calculate_changes(&resp, "mbx_chg") {
        let (_, fresh_mbx_state) = fetch_mailboxes(client, ctx).await?;
        (fresh_mbx_state, true)
    } else {
        let mbx_chg: ChangesResponse = resp.take_method_response("Mailbox/changes", "mbx_chg")?;
        let changed = !mbx_chg.created.is_empty()
            || !mbx_chg.updated.is_empty()
            || !mbx_chg.destroyed.is_empty()
            || mbx_chg.new_state != cp.mailbox_state;
        (mbx_chg.new_state, changed)
    };

    if is_cannot_calculate_changes(&resp, "eml_chg") {
        return full_resync(client, ctx, &account_id, max_in_get, max_calls).await;
    }

    let email_chg: ChangesResponse = resp.take_method_response("Email/changes", "eml_chg")?;

    let mut fetch_ids = Vec::with_capacity(email_chg.created.len() + email_chg.updated.len());
    let mut seen = BTreeSet::new();
    for id in email_chg.created.iter().chain(email_chg.updated.iter()) {
        if seen.insert(id.clone()) {
            fetch_ids.push(id.clone());
        }
    }

    let (emails, _) =
        fetch_emails_chunked(client, ctx, &account_id, &fetch_ids, max_in_get, max_calls).await?;

    let next_cp = JmapSyncCheckpoint {
        account_id,
        mailbox_state: new_mailbox_state,
        email_state: email_chg.new_state,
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
    let mut position = 0u64;
    let page_limit = max_in_get.max(1) as u64;
    let mut last_query_state = None;

    loop {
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
        all_ids.extend(q.ids);
        let next_pos = q.position.saturating_add(page_len);
        let reached_end = page_len == 0
            || page_len < page_limit
            || q.total.is_some_and(|total| next_pos >= total);
        if reached_end {
            break;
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

/// Fetches the raw RFC 5322 bytes of a message by looking up its `blobId` via `Email/get`
/// and downloading through the session `downloadUrl` template.
pub async fn fetch_raw_message(
    client: &JmapClient,
    ctx: &DriverCtx,
    remote_id: &str,
) -> DriverResult<Bytes> {
    let (_session, account_id) = client.mail_session_and_account(ctx).await?;
    let call = Invocation::new(
        "Email/get",
        serde_json::json!({
            "accountId": account_id,
            "ids": [remote_id],
            "properties": ["id", "blobId"]
        }),
        "raw0",
    );
    let resp = client
        .call_batch(
            ctx,
            vec![CAPABILITY_CORE.to_owned(), CAPABILITY_MAIL.to_owned()],
            vec![call],
        )
        .await?;
    let parsed: EmailGetResponse = resp.take_method_response("Email/get", "raw0")?;
    if parsed.not_found.iter().any(|id| id == remote_id) {
        return Err(DriverError::NotFound {
            resource: "message",
            id: remote_id.to_owned(),
        });
    }
    let email = parsed
        .list
        .into_iter()
        .find(|e| e.id == remote_id)
        .ok_or_else(|| DriverError::NotFound {
            resource: "message",
            id: remote_id.to_owned(),
        })?;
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
    let call = Invocation::new(
        "Email/get",
        serde_json::json!({
            "accountId": account_id,
            "ids": [remote_message_id],
            "properties": ["id", "attachments", "bodyStructure", "textBody", "htmlBody"]
        }),
        "att0",
    );
    let resp = client
        .call_batch(
            ctx,
            vec![CAPABILITY_CORE.to_owned(), CAPABILITY_MAIL.to_owned()],
            vec![call],
        )
        .await?;
    let parsed: EmailGetResponse = resp.take_method_response("Email/get", "att0")?;
    if parsed.not_found.iter().any(|id| id == remote_message_id) {
        return Err(DriverError::NotFound {
            resource: "message",
            id: remote_message_id.to_owned(),
        });
    }
    let email = parsed
        .list
        .into_iter()
        .find(|e| e.id == remote_message_id)
        .ok_or_else(|| DriverError::NotFound {
            resource: "message",
            id: remote_message_id.to_owned(),
        })?;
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

fn is_cannot_calculate_changes(resp: &JmapResponse, call_id: &str) -> bool {
    resp.find_call(call_id).is_some_and(|inv| {
        inv.name() == "error"
            && inv.args().get("type").and_then(serde_json::Value::as_str)
                == Some("cannotCalculateChanges")
    })
}
