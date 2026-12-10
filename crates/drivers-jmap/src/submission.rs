//! RFC 8621 outbound mail submission (`Email/import` + `EmailSubmission/set`),
//! atomic `onSuccessUpdateEmail` Sent filing, RFC 4865/8621 `HOLDFOR` delayed sends
//! (clamped to `maxDelayedSend`), `undoStatus: "canceled"` cancellation, and crash-safe
//! [`DriverError::AmbiguousSend`] semantics.

use std::collections::BTreeMap;

use chrono::{DateTime, Duration, Utc};
use engine::{
    DriverCtx, DriverError, DriverResult, RawMimePayload, SendResult, SentCopyPolicy,
    VerifiedOutbound,
};
use serde::Deserialize;

use crate::client::{Invocation, JmapClient, SetError, escape_json_pointer_segment, map_set_error};
use crate::identities::{list_identities, match_identity};
use crate::session::{CAPABILITY_CORE, CAPABILITY_MAIL, CAPABILITY_SUBMISSION};
use crate::sync::fetch_mailboxes;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EmailImportResponse {
    #[serde(default)]
    created: Option<BTreeMap<String, CreatedEmail>>,
    #[serde(default)]
    not_created: Option<BTreeMap<String, SetError>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreatedEmail {
    id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EmailSubmissionSetResponse {
    #[serde(default)]
    created: Option<BTreeMap<String, CreatedSubmission>>,
    #[serde(default)]
    updated: Option<BTreeMap<String, Option<serde_json::Value>>>,
    #[serde(default)]
    not_created: Option<BTreeMap<String, SetError>>,
    #[serde(default)]
    not_updated: Option<BTreeMap<String, SetError>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreatedSubmission {
    id: String,
    #[serde(default)]
    undo_status: Option<String>,
    #[serde(default)]
    send_at: Option<DateTime<Utc>>,
}

/// Clamps a requested `HOLDFOR` delay (in seconds) against the server's `maxDelayedSend` limit.
/// Returns `None` when either `requested_secs` or `max_delayed_send` is zero/absent.
#[must_use]
pub fn clamp_hold_for_secs(requested_secs: Option<u32>, max_delayed_send: u32) -> Option<u32> {
    let req = requested_secs?;
    if req == 0 || max_delayed_send == 0 {
        return None;
    }
    Some(req.min(max_delayed_send))
}

/// Dispatches an outbound RFC 5322 message guarded by an unforgeable [`VerifiedOutbound`] witness:
/// 1. Verifies `urn:ietf:params:jmap:submission` capability and matches sender `Identity`
///    (exact match precedence + strict wildcard domain boundary).
/// 2. Uploads RFC 5322 blob via `uploadUrl`.
/// 3. Batches `Email/import` (into Drafts) + `EmailSubmission/set` with `onSuccessUpdateEmail`
///    (atomic move to Sent + remove `$draft`) and optional RFC 8621 `HOLDFOR` clamped to
///    `maxDelayedSend`.
/// 4. Returns [`DriverError::AmbiguousSend`] if transport fails after `EmailSubmission/set`
///    is dispatched on the wire.
pub async fn send_raw(
    client: &JmapClient,
    ctx: &DriverCtx,
    outbound: VerifiedOutbound<RawMimePayload>,
) -> DriverResult<SendResult> {
    let payload = outbound.into_payload();

    if payload.from.address.trim().is_empty() {
        return Err(DriverError::InvalidInput {
            detail: "outbound From address must not be empty".to_owned(),
        });
    }
    if payload.envelope_recipients.is_empty() {
        return Err(DriverError::InvalidInput {
            detail: "outbound submission requires at least one envelope recipient".to_owned(),
        });
    }

    let (session, account_id) = client.submission_session_and_account(ctx).await?;
    if !session.account_has_capability(&account_id, CAPABILITY_SUBMISSION) {
        return Err(DriverError::NotSupported {
            detail: "JMAP account does not advertise urn:ietf:params:jmap:submission".to_owned(),
        });
    }

    let identities = list_identities(client, ctx).await?;
    let matched_identity = match_identity(&identities, &payload.from.address).ok_or_else(|| {
        DriverError::InvalidInput {
            detail: format!(
                "no JMAP sender identity matches From address '{}'",
                payload.from.address
            ),
        }
    })?;

    let (mailboxes, _) = fetch_mailboxes(client, ctx).await?;
    let drafts_id = mailboxes
        .iter()
        .find(|m| {
            m.role
                .as_deref()
                .is_some_and(|r| r.eq_ignore_ascii_case("drafts"))
        })
        .map(|m| m.id.clone());
    let sent_id = mailboxes
        .iter()
        .find(|m| {
            m.role
                .as_deref()
                .is_some_and(|r| r.eq_ignore_ascii_case("sent"))
        })
        .map(|m| m.id.clone());

    let stage_mailbox_id = drafts_id
        .clone()
        .or_else(|| sent_id.clone())
        .or_else(|| mailboxes.first().map(|m| m.id.clone()))
        .ok_or_else(|| DriverError::NotFound {
            resource: "mailbox",
            id: "drafts".to_owned(),
        })?;

    // Step 1: Upload raw RFC 5322 blob before submission (pre-dispatch errors are safely retryable).
    let upload = client
        .upload_blob(ctx, &account_id, "message/rfc822", payload.raw_mime)
        .await?;

    // Step 2: Clamp HOLDFOR delay to server's `maxDelayedSend`.
    let max_delayed = session.max_delayed_send(Some(&account_id));
    let hold_for = clamp_hold_for_secs(payload.hold_for_secs, max_delayed);

    let mail_from_params = hold_for.map(|secs| {
        serde_json::json!({
            "HOLDFOR": secs.to_string()
        })
    });
    let rcpt_to: Vec<serde_json::Value> = payload
        .envelope_recipients
        .iter()
        .map(|addr| {
            serde_json::json!({
                "email": addr.trim(),
                "parameters": serde_json::Value::Null
            })
        })
        .collect();

    let envelope = serde_json::json!({
        "mailFrom": {
            "email": matched_identity.normalized_from,
            "parameters": mail_from_params
        },
        "rcptTo": rcpt_to
    });

    let mut stage_mbx_map = serde_json::Map::new();
    stage_mbx_map.insert(stage_mailbox_id.clone(), serde_json::Value::Bool(true));

    let import_call = Invocation::new(
        "Email/import",
        serde_json::json!({
            "accountId": account_id,
            "emails": {
                "draft0": {
                    "blobId": upload.blob_id,
                    "mailboxIds": serde_json::Value::Object(stage_mbx_map),
                    "keywords": {
                        "$draft": true,
                        "$seen": true
                    }
                }
            }
        }),
        "imp0",
    );

    let mut submission_args = serde_json::Map::new();
    submission_args.insert("accountId".to_owned(), serde_json::json!(account_id));
    submission_args.insert(
        "create".to_owned(),
        serde_json::json!({
            "sub0": {
                "identityId": matched_identity.identity.id,
                "emailId": "#draft0",
                "envelope": envelope
            }
        }),
    );

    let mut sent_copy_filed = false;
    match payload.sent_copy_policy {
        SentCopyPolicy::None => {
            submission_args.insert(
                "onSuccessDestroyEmail".to_owned(),
                serde_json::json!(["#sub0"]),
            );
        }
        SentCopyPolicy::AutoFiledByServer | SentCopyPolicy::AppendToSent => {
            if let Some(ref target_sent_id) = sent_id {
                let mut update_patch = serde_json::Map::new();
                if stage_mailbox_id != *target_sent_id {
                    update_patch.insert(
                        format!(
                            "mailboxIds/{}",
                            escape_json_pointer_segment(&stage_mailbox_id)
                        ),
                        serde_json::Value::Null,
                    );
                    update_patch.insert(
                        format!("mailboxIds/{}", escape_json_pointer_segment(target_sent_id)),
                        serde_json::Value::Bool(true),
                    );
                }
                update_patch.insert("keywords/$draft".to_owned(), serde_json::Value::Null);
                update_patch.insert("keywords/$seen".to_owned(), serde_json::Value::Bool(true));

                submission_args.insert(
                    "onSuccessUpdateEmail".to_owned(),
                    serde_json::json!({
                        "#sub0": serde_json::Value::Object(update_patch)
                    }),
                );
                sent_copy_filed = true;
            }
        }
    }

    let submit_call = Invocation::new(
        "EmailSubmission/set",
        serde_json::Value::Object(submission_args),
        "sub0",
    );

    // Step 3: Dispatch with crash-safe AmbiguousSend protection!
    let resp = client
        .call_batch_submission(
            ctx,
            vec![
                CAPABILITY_CORE.to_owned(),
                CAPABILITY_MAIL.to_owned(),
                CAPABILITY_SUBMISSION.to_owned(),
            ],
            vec![import_call, submit_call],
        )
        .await?;

    let import_resp: EmailImportResponse = resp.take_method_response("Email/import", "imp0")?;
    if let Some(err) = import_resp
        .not_created
        .as_ref()
        .and_then(|m| m.get("draft0"))
    {
        return Err(map_set_error("message", "draft0", err));
    }
    let remote_message_id = import_resp
        .created
        .as_ref()
        .and_then(|m| m.get("draft0"))
        .map(|c| c.id.clone());

    let submit_resp: EmailSubmissionSetResponse =
        resp.take_method_response("EmailSubmission/set", "sub0")?;
    if let Some(err) = submit_resp.not_created.as_ref().and_then(|m| m.get("sub0")) {
        return Err(map_set_error("email_submission", "sub0", err));
    }
    let created_sub = submit_resp
        .created
        .as_ref()
        .and_then(|m| m.get("sub0"))
        .ok_or_else(|| DriverError::AmbiguousSend {
            reason: "JMAP EmailSubmission/set returned neither created nor notCreated for sub0"
                .to_owned(),
        })?;

    let is_pending_hold = created_sub
        .undo_status
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case("pending"));

    let held_until = if let Some(secs) = hold_for {
        if is_pending_hold {
            Some(
                created_sub
                    .send_at
                    .unwrap_or_else(|| Utc::now() + Duration::seconds(i64::from(secs))),
            )
        } else if created_sub.undo_status.is_none() {
            created_sub
                .send_at
                .or_else(|| Some(Utc::now() + Duration::seconds(i64::from(secs))))
        } else {
            None
        }
    } else if is_pending_hold {
        created_sub.send_at
    } else {
        None
    };

    Ok(SendResult {
        remote_message_id,
        remote_submission_id: Some(created_sub.id.clone()),
        held_until,
        sent_copy_filed,
    })
}

/// Cancels a server-held `HOLDFOR` submission via RFC 8621
/// `EmailSubmission/set { update: { id: { undoStatus: "canceled" } } }`.
///
/// Returns `Ok(true)` if the server canceled the held send, or `Ok(false)` if the hold window
/// had already elapsed (`cannotUnsend` or `notFound`).
pub async fn cancel_held_send(
    client: &JmapClient,
    ctx: &DriverCtx,
    remote_submission_id: &str,
) -> DriverResult<bool> {
    if remote_submission_id.trim().is_empty() {
        return Err(DriverError::InvalidInput {
            detail: "remote_submission_id must not be empty".to_owned(),
        });
    }

    let (_session, account_id) = client.submission_session_and_account(ctx).await?;
    let mut update_map = serde_json::Map::new();
    update_map.insert(
        remote_submission_id.to_owned(),
        serde_json::json!({ "undoStatus": "canceled" }),
    );

    let call = Invocation::new(
        "EmailSubmission/set",
        serde_json::json!({
            "accountId": account_id,
            "update": serde_json::Value::Object(update_map)
        }),
        "cancel0",
    );
    let resp = client
        .call_batch(
            ctx,
            vec![CAPABILITY_CORE.to_owned(), CAPABILITY_SUBMISSION.to_owned()],
            vec![call],
        )
        .await?;
    let parsed: EmailSubmissionSetResponse =
        resp.take_method_response("EmailSubmission/set", "cancel0")?;

    if parsed
        .updated
        .as_ref()
        .is_some_and(|m| m.contains_key(remote_submission_id))
    {
        return Ok(true);
    }

    if let Some(err) = parsed
        .not_updated
        .as_ref()
        .and_then(|m| m.get(remote_submission_id))
    {
        if err.error_type == "cannotUnsend" || err.error_type == "notFound" {
            return Ok(false);
        }
        return Err(map_set_error("email_submission", remote_submission_id, err));
    }

    Ok(false)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn clamps_hold_for_to_server_max_delayed_send() {
        assert_eq!(clamp_hold_for_secs(None, 3600), None);
        assert_eq!(clamp_hold_for_secs(Some(0), 3600), None);
        assert_eq!(clamp_hold_for_secs(Some(30), 0), None);
        assert_eq!(clamp_hold_for_secs(Some(30), 3600), Some(30));
        assert_eq!(clamp_hold_for_secs(Some(7200), 3600), Some(3600));
    }
}
