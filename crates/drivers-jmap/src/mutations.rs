//! RFC 8621 message mutations (`Email/set`, `Email/import`), keyword & `mailboxIds`
//! JSON Pointer patching, draft upload/rotation, and permanent purge.

use std::collections::BTreeMap;

use bytes::Bytes;
use core_model::Keyword;
use engine::{DraftUploadResult, DriverCtx, DriverError, DriverResult, MessageMutation};
use serde::Deserialize;

use crate::client::{Invocation, JmapClient, SetError, escape_json_pointer_segment, map_set_error};
use crate::session::{CAPABILITY_CORE, CAPABILITY_MAIL};
use crate::sync::find_mailbox_id_by_role;

/// Standard RFC 8621 `$notjunk` keyword string.
pub const KEYWORD_NOT_JUNK: &str = "$notjunk";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EmailSetResponse {
    #[serde(default)]
    new_state: String,
    #[serde(default)]
    updated: Option<BTreeMap<String, Option<serde_json::Value>>>,
    #[serde(default)]
    destroyed: Option<Vec<String>>,
    #[serde(default)]
    not_updated: Option<BTreeMap<String, SetError>>,
    #[serde(default)]
    not_destroyed: Option<BTreeMap<String, SetError>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EmailImportResponse {
    #[serde(default)]
    new_state: String,
    #[serde(default)]
    created: Option<BTreeMap<String, EmailImportCreated>>,
    #[serde(default)]
    not_created: Option<BTreeMap<String, SetError>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EmailImportCreated {
    id: String,
}

/// Builds an RFC 8620 `PatchObject` for `Email/set` translating [`MessageMutation`]
/// into `keywords/<kw>` and `mailboxIds/<id>` JSON Pointer entries.
#[must_use]
pub fn build_email_patch(mutation: &MessageMutation) -> serde_json::Map<String, serde_json::Value> {
    let mut patch = serde_json::Map::new();

    for mbx_id in &mutation.remove_remote_containers {
        let key = format!("mailboxIds/{}", escape_json_pointer_segment(mbx_id));
        patch.insert(key, serde_json::Value::Null);
    }
    for mbx_id in &mutation.add_remote_containers {
        let key = format!("mailboxIds/{}", escape_json_pointer_segment(mbx_id));
        patch.insert(key, serde_json::Value::Bool(true));
    }
    for kw in &mutation.remove_keywords {
        let key = format!("keywords/{}", escape_json_pointer_segment(kw.as_str()));
        patch.insert(key, serde_json::Value::Null);
    }
    for kw in &mutation.add_keywords {
        let key = format!("keywords/{}", escape_json_pointer_segment(kw.as_str()));
        patch.insert(key, serde_json::Value::Bool(true));
        if *kw == Keyword::Junk {
            patch.insert(
                format!("keywords/{}", escape_json_pointer_segment(KEYWORD_NOT_JUNK)),
                serde_json::Value::Null,
            );
        } else if kw.as_str().eq_ignore_ascii_case(KEYWORD_NOT_JUNK) {
            patch.insert(
                format!(
                    "keywords/{}",
                    escape_json_pointer_segment(Keyword::Junk.as_str())
                ),
                serde_json::Value::Null,
            );
        }
    }

    patch
}

/// Applies container (`mailboxIds`) and keyword (`$seen`, `$flagged`, `$draft`, `$answered`,
/// `$forwarded`, `$junk`, `$notjunk`, custom) mutations via `Email/set { update }`.
pub async fn apply_mutation(
    client: &JmapClient,
    ctx: &DriverCtx,
    remote_id: &str,
    mutation: &MessageMutation,
) -> DriverResult<()> {
    let patch = build_email_patch(mutation);
    if patch.is_empty() {
        return Ok(());
    }

    let (_session, account_id) = client.mail_session_and_account(ctx).await?;
    let mut update_map = serde_json::Map::new();
    update_map.insert(remote_id.to_owned(), serde_json::Value::Object(patch));

    let call = Invocation::new(
        "Email/set",
        serde_json::json!({
            "accountId": account_id,
            "update": serde_json::Value::Object(update_map)
        }),
        "mut0",
    );
    let resp = client
        .call_batch(
            ctx,
            vec![CAPABILITY_CORE.to_owned(), CAPABILITY_MAIL.to_owned()],
            vec![call],
        )
        .await?;
    let parsed: EmailSetResponse = resp.take_method_response("Email/set", "mut0")?;
    if let Some(err) = parsed.not_updated.as_ref().and_then(|m| m.get(remote_id)) {
        return Err(map_set_error("message", remote_id, err));
    }
    let updated_ok = parsed
        .updated
        .as_ref()
        .is_some_and(|m| m.contains_key(remote_id));
    if !updated_ok {
        return Err(DriverError::NotFound {
            resource: "message",
            id: remote_id.to_owned(),
        });
    }
    Ok(())
}

/// Uploads a raw RFC 5322 message blob and imports it into `remote_container_id` with `keywords`.
pub async fn append_raw_message(
    client: &JmapClient,
    ctx: &DriverCtx,
    remote_container_id: &str,
    raw_mime: Bytes,
    keywords: &[Keyword],
) -> DriverResult<String> {
    let (_session, account_id) = client.mail_session_and_account(ctx).await?;
    let upload = client
        .upload_blob(ctx, &account_id, "message/rfc822", raw_mime)
        .await?;

    let mut kw_map = serde_json::Map::new();
    for kw in keywords {
        kw_map.insert(kw.as_str().to_owned(), serde_json::Value::Bool(true));
    }
    let mut mbx_map = serde_json::Map::new();
    mbx_map.insert(
        remote_container_id.to_owned(),
        serde_json::Value::Bool(true),
    );

    let call = Invocation::new(
        "Email/import",
        serde_json::json!({
            "accountId": account_id,
            "emails": {
                "imp0": {
                    "blobId": upload.blob_id,
                    "mailboxIds": serde_json::Value::Object(mbx_map),
                    "keywords": serde_json::Value::Object(kw_map)
                }
            }
        }),
        "imp0",
    );
    let resp = client
        .call_batch(
            ctx,
            vec![CAPABILITY_CORE.to_owned(), CAPABILITY_MAIL.to_owned()],
            vec![call],
        )
        .await?;
    let parsed: EmailImportResponse = resp.take_method_response("Email/import", "imp0")?;
    if let Some(err) = parsed.not_created.as_ref().and_then(|m| m.get("imp0")) {
        return Err(map_set_error("message", "imp0", err));
    }
    parsed
        .created
        .as_ref()
        .and_then(|m| m.get("imp0"))
        .map(|c| c.id.clone())
        .ok_or_else(|| DriverError::Transient {
            detail: "JMAP Email/import did not return created email id".to_owned(),
        })
}

/// Permanently destroys a remote message via `Email/set { destroy }`.
pub async fn purge_message(
    client: &JmapClient,
    ctx: &DriverCtx,
    remote_id: &str,
) -> DriverResult<()> {
    let (_session, account_id) = client.mail_session_and_account(ctx).await?;
    let call = Invocation::new(
        "Email/set",
        serde_json::json!({
            "accountId": account_id,
            "destroy": [remote_id]
        }),
        "del0",
    );
    let resp = client
        .call_batch(
            ctx,
            vec![CAPABILITY_CORE.to_owned(), CAPABILITY_MAIL.to_owned()],
            vec![call],
        )
        .await?;
    let parsed: EmailSetResponse = resp.take_method_response("Email/set", "del0")?;
    if let Some(err) = parsed.not_destroyed.as_ref().and_then(|m| m.get(remote_id)) {
        return Err(map_set_error("message", remote_id, err));
    }
    let destroyed_ok = parsed
        .destroyed
        .as_ref()
        .is_some_and(|ids| ids.iter().any(|id| id == remote_id));
    if !destroyed_ok {
        return Err(DriverError::NotFound {
            resource: "message",
            id: remote_id.to_owned(),
        });
    }
    Ok(())
}

/// Uploads a draft into the account's `drafts` mailbox (`$draft` + `$seen`), atomically
/// destroying `existing_remote_id` in the same batched JMAP request when rotating an existing draft.
pub async fn upsert_draft(
    client: &JmapClient,
    ctx: &DriverCtx,
    existing_remote_id: Option<&str>,
    raw_mime: Bytes,
) -> DriverResult<DraftUploadResult> {
    let (session, account_id) = client.mail_session_and_account(ctx).await?;
    let drafts_mbx_id = find_mailbox_id_by_role(client, ctx, "drafts")
        .await?
        .ok_or_else(|| DriverError::NotFound {
            resource: "mailbox",
            id: "drafts".to_owned(),
        })?;

    let upload = client
        .upload_blob(ctx, &account_id, "message/rfc822", raw_mime)
        .await?;

    let mut mbx_map = serde_json::Map::new();
    mbx_map.insert(drafts_mbx_id, serde_json::Value::Bool(true));

    let import_call = Invocation::new(
        "Email/import",
        serde_json::json!({
            "accountId": account_id,
            "emails": {
                "dft0": {
                    "blobId": upload.blob_id,
                    "mailboxIds": serde_json::Value::Object(mbx_map),
                    "keywords": {
                        "$draft": true,
                        "$seen": true
                    }
                }
            }
        }),
        "dft_imp",
    );

    let rotate_id = existing_remote_id.filter(|s| !s.is_empty());
    let max_calls = session.max_calls_in_request();

    let (import_resp, del_state) = if let Some(old_id) = rotate_id
        && max_calls >= 2
    {
        let del_call = Invocation::new(
            "Email/set",
            serde_json::json!({
                "accountId": account_id,
                "destroy": [old_id]
            }),
            "dft_del_old",
        );
        let resp = client
            .call_batch(
                ctx,
                vec![CAPABILITY_CORE.to_owned(), CAPABILITY_MAIL.to_owned()],
                vec![import_call, del_call],
            )
            .await?;
        let import_resp: EmailImportResponse =
            resp.take_method_response("Email/import", "dft_imp")?;
        let del_state = resp
            .take_method_response::<EmailSetResponse>("Email/set", "dft_del_old")
            .ok()
            .filter(|r| !r.new_state.is_empty())
            .map(|r| r.new_state);
        (import_resp, del_state)
    } else {
        let resp = client
            .call_batch(
                ctx,
                vec![CAPABILITY_CORE.to_owned(), CAPABILITY_MAIL.to_owned()],
                vec![import_call],
            )
            .await?;
        let import_resp: EmailImportResponse =
            resp.take_method_response("Email/import", "dft_imp")?;
        let del_state = if let Some(old_id) = rotate_id {
            let del_call = Invocation::new(
                "Email/set",
                serde_json::json!({
                    "accountId": account_id,
                    "destroy": [old_id]
                }),
                "dft_del_old",
            );
            client
                .call_batch(
                    ctx,
                    vec![CAPABILITY_CORE.to_owned(), CAPABILITY_MAIL.to_owned()],
                    vec![del_call],
                )
                .await
                .ok()
                .and_then(|r| {
                    r.take_method_response::<EmailSetResponse>("Email/set", "dft_del_old")
                        .ok()
                })
                .filter(|r| !r.new_state.is_empty())
                .map(|r| r.new_state)
        } else {
            None
        };
        (import_resp, del_state)
    };

    if let Some(err) = import_resp.not_created.as_ref().and_then(|m| m.get("dft0")) {
        return Err(map_set_error("draft", "dft0", err));
    }
    let created_id = import_resp
        .created
        .as_ref()
        .and_then(|m| m.get("dft0"))
        .map(|c| c.id.clone())
        .ok_or_else(|| DriverError::Transient {
            detail: "JMAP Email/import did not return created draft id".to_owned(),
        })?;

    let final_state =
        del_state.or_else(|| (!import_resp.new_state.is_empty()).then_some(import_resp.new_state));

    Ok(DraftUploadResult {
        remote_id: created_id,
        etag_or_modseq: final_state,
    })
}

/// Deletes a remote draft via `Email/set { destroy }`.
pub async fn delete_draft(
    client: &JmapClient,
    ctx: &DriverCtx,
    remote_id: &str,
) -> DriverResult<()> {
    purge_message(client, ctx, remote_id).await
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn builds_patch_object_with_keywords_and_mailbox_ids() {
        let mutation = MessageMutation {
            add_remote_containers: vec!["mbx/archive".to_owned()],
            remove_remote_containers: vec!["mbx-inbox".to_owned()],
            add_keywords: vec![
                Keyword::Seen,
                Keyword::Flagged,
                Keyword::Junk,
                Keyword::Custom("$label~1".to_owned()),
            ],
            remove_keywords: vec![Keyword::Draft, Keyword::Answered],
        };
        let patch = build_email_patch(&mutation);
        assert_eq!(
            patch.get("mailboxIds/mbx~1archive"),
            Some(&serde_json::json!(true))
        );
        assert_eq!(
            patch.get("mailboxIds/mbx-inbox"),
            Some(&serde_json::Value::Null)
        );
        assert_eq!(patch.get("keywords/$seen"), Some(&serde_json::json!(true)));
        assert_eq!(
            patch.get("keywords/$flagged"),
            Some(&serde_json::json!(true))
        );
        assert_eq!(patch.get("keywords/$junk"), Some(&serde_json::json!(true)));
        assert_eq!(
            patch.get("keywords/$notjunk"),
            Some(&serde_json::Value::Null)
        );
        assert_eq!(
            patch.get("keywords/$label~01"),
            Some(&serde_json::json!(true))
        );
        assert_eq!(patch.get("keywords/$draft"), Some(&serde_json::Value::Null));
        assert_eq!(
            patch.get("keywords/$answered"),
            Some(&serde_json::Value::Null)
        );
    }
}
