//! RFC 8621 outbound mail submission (`Email/import` + `EmailSubmission/set`),
//! RFC 3834 `Auto-Submitted` stamping, atomic `onSuccessUpdateEmail` Sent filing,
//! RFC 4865/8621 `HOLDFOR` delayed sends (clamped to `maxDelayedSend`),
//! `undoStatus: "canceled"` cancellation, and crash-safe [`DriverError::AmbiguousSend`] semantics.

use std::collections::BTreeMap;

use bytes::Bytes;
use chrono::{DateTime, Duration, Utc};
use engine::{
    DriverCtx, DriverError, DriverResult, RawMimePayload, SendResult, SentCopyPolicy,
    VerifiedOutbound,
};
use serde::Deserialize;

use crate::client::{
    Invocation, JmapClient, JmapMethodError, JmapResponse, SetError, escape_json_pointer_segment,
    map_method_error, map_set_error,
};
use crate::identities::{JmapIdentity, list_identities, match_identity};
use crate::session::{CAPABILITY_CORE, CAPABILITY_MAIL, CAPABILITY_SUBMISSION};
use crate::sync::{JmapMailbox, fetch_mailboxes};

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
struct IdentityGetResponse {
    list: Vec<JmapIdentity>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MailboxGetResponse {
    list: Vec<JmapMailbox>,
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

/// Ensures `raw_mime` carries an RFC 3834 `Auto-Submitted` header inside its RFC 5322 header
/// block before blob upload when `VerifiedOutbound::stamp_auto_submitted()` is `true`.
#[must_use]
pub fn ensure_auto_submitted_header(raw_mime: Bytes) -> Bytes {
    let raw = raw_mime.as_ref();
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n"))
        .unwrap_or(raw.len());
    let header_block = String::from_utf8_lossy(&raw[..header_end]);
    let already_present = header_block.lines().any(|line| {
        !line.starts_with([' ', '\t'])
            && line
                .split_once(':')
                .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case("Auto-Submitted"))
    });
    if already_present {
        return raw_mime;
    }
    let mut stamped = Vec::with_capacity(raw.len() + 32);
    stamped.extend_from_slice(b"Auto-Submitted: auto-generated\r\n");
    stamped.extend_from_slice(raw);
    Bytes::from(stamped)
}

/// Dispatches an outbound RFC 5322 message guarded by an unforgeable [`VerifiedOutbound`] witness:
/// 1. Honors `outbound.stamp_auto_submitted()` by stamping `Auto-Submitted: auto-generated`
///    before uploading the RFC 5322 blob.
/// 2. Verifies `urn:ietf:params:jmap:submission` capability and resolves sender `Identity`
///    (exact match precedence + strict wildcard domain boundary) + Drafts/Sent mailboxes
///    (batched in a single round-trip when `maxCallsInRequest >= 2`).
/// 3. Uploads RFC 5322 blob via `uploadUrl`.
/// 4. Dispatches `Email/import` + `EmailSubmission/set` with `onSuccessUpdateEmail`
///    (atomic move to Sent + remove `$draft`) and optional RFC 8621 `HOLDFOR` clamped to
///    `maxDelayedSend`.
/// 5. Returns [`DriverError::AmbiguousSend`] with ZERO retries if any post-dispatch transport,
///    timeout, HTTP 5xx, or response parse anomaly occurs after `EmailSubmission/set` wire send.
pub async fn send_raw(
    client: &JmapClient,
    ctx: &DriverCtx,
    outbound: VerifiedOutbound<RawMimePayload>,
) -> DriverResult<SendResult> {
    let stamp_auto_submitted = outbound.stamp_auto_submitted();
    let mut payload = outbound.into_payload();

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
    for rcpt in &payload.envelope_recipients {
        let trimmed = rcpt.trim();
        if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(DriverError::InvalidInput {
                detail: format!("invalid outbound envelope recipient '{rcpt}'"),
            });
        }
    }

    if stamp_auto_submitted {
        payload.raw_mime = ensure_auto_submitted_header(payload.raw_mime);
    }

    let (session, account_id) = client.submission_session_and_account(ctx).await?;
    if !session.account_has_capability(&account_id, CAPABILITY_SUBMISSION) {
        return Err(DriverError::NotSupported {
            detail: "JMAP account does not advertise urn:ietf:params:jmap:submission".to_owned(),
        });
    }
    let mail_account_id = session.resolve_mail_account_id(client.account_override())?;
    let max_calls = session.max_calls_in_request();

    let (identities, mailboxes) =
        fetch_identities_and_mailboxes(client, ctx, &account_id, &mail_account_id, max_calls)
            .await?;

    let matched_identity = match_identity(&identities, &payload.from.address).ok_or_else(|| {
        DriverError::InvalidInput {
            detail: format!(
                "no JMAP sender identity matches From address '{}'",
                payload.from.address
            ),
        }
    })?;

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

    let (sent_copy_filed, on_success_field) = build_sent_copy_action(
        payload.sent_copy_policy,
        &stage_mailbox_id,
        sent_id.as_deref(),
    );

    let (remote_message_id, submit_resp) = if max_calls >= 2 {
        let submit_call = build_submission_invocation(
            &account_id,
            &matched_identity.identity.id,
            "#draft0",
            &envelope,
            on_success_field,
        );
        // Step 3: Dispatch atomically with zero-retry crash-safe AmbiguousSend protection!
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
        let imported_id = import_resp
            .created
            .as_ref()
            .and_then(|m| m.get("draft0"))
            .map(|c| c.id.clone());
        let parsed_submit = parse_submission_response(&resp, "sub0")?;
        (imported_id, parsed_submit)
    } else {
        // Server enforces maxCallsInRequest == 1: import first (safe), then submit once.
        let imp_resp_env = client
            .call_batch(
                ctx,
                vec![CAPABILITY_CORE.to_owned(), CAPABILITY_MAIL.to_owned()],
                vec![import_call],
            )
            .await?;
        let import_resp: EmailImportResponse =
            imp_resp_env.take_method_response("Email/import", "imp0")?;
        if let Some(err) = import_resp
            .not_created
            .as_ref()
            .and_then(|m| m.get("draft0"))
        {
            return Err(map_set_error("message", "draft0", err));
        }
        let imported_id = import_resp
            .created
            .as_ref()
            .and_then(|m| m.get("draft0"))
            .map(|c| c.id.clone())
            .ok_or_else(|| DriverError::Transient {
                detail: "JMAP Email/import did not return created email id".to_owned(),
            })?;

        let submit_call = build_submission_invocation(
            &account_id,
            &matched_identity.identity.id,
            &imported_id,
            &envelope,
            on_success_field,
        );
        let resp = client
            .call_batch_submission(
                ctx,
                vec![
                    CAPABILITY_CORE.to_owned(),
                    CAPABILITY_MAIL.to_owned(),
                    CAPABILITY_SUBMISSION.to_owned(),
                ],
                vec![submit_call],
            )
            .await?;
        let parsed_submit = parse_submission_response(&resp, "sub0")?;
        (Some(imported_id), parsed_submit)
    };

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

async fn fetch_identities_and_mailboxes(
    client: &JmapClient,
    ctx: &DriverCtx,
    submission_account_id: &str,
    mail_account_id: &str,
    max_calls: usize,
) -> DriverResult<(Vec<JmapIdentity>, Vec<JmapMailbox>)> {
    if max_calls < 2 {
        let identities = list_identities(client, ctx).await?;
        let (mailboxes, _) = fetch_mailboxes(client, ctx).await?;
        return Ok((identities, mailboxes));
    }

    let id_call = Invocation::new(
        "Identity/get",
        serde_json::json!({
            "accountId": submission_account_id,
            "ids": serde_json::Value::Null
        }),
        "id0",
    );
    let mbx_call = Invocation::new(
        "Mailbox/get",
        serde_json::json!({
            "accountId": mail_account_id,
            "ids": serde_json::Value::Null
        }),
        "mbx0",
    );
    let resp = client
        .call_batch(
            ctx,
            vec![
                CAPABILITY_CORE.to_owned(),
                CAPABILITY_MAIL.to_owned(),
                CAPABILITY_SUBMISSION.to_owned(),
            ],
            vec![id_call, mbx_call],
        )
        .await?;
    let id_resp: IdentityGetResponse = resp.take_method_response("Identity/get", "id0")?;
    let mbx_resp: MailboxGetResponse = resp.take_method_response("Mailbox/get", "mbx0")?;
    Ok((id_resp.list, mbx_resp.list))
}

fn build_sent_copy_action(
    policy: SentCopyPolicy,
    stage_mailbox_id: &str,
    sent_id: Option<&str>,
) -> (bool, Option<(&'static str, serde_json::Value)>) {
    match policy {
        SentCopyPolicy::None => (
            false,
            Some(("onSuccessDestroyEmail", serde_json::json!(["#sub0"]))),
        ),
        SentCopyPolicy::AutoFiledByServer | SentCopyPolicy::AppendToSent => {
            let Some(target_sent_id) = sent_id else {
                return (false, None);
            };
            let mut update_patch = serde_json::Map::new();
            if stage_mailbox_id != target_sent_id {
                update_patch.insert(
                    format!(
                        "mailboxIds/{}",
                        escape_json_pointer_segment(stage_mailbox_id)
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
            (
                true,
                Some((
                    "onSuccessUpdateEmail",
                    serde_json::json!({
                        "#sub0": serde_json::Value::Object(update_patch)
                    }),
                )),
            )
        }
    }
}

fn build_submission_invocation(
    account_id: &str,
    identity_id: &str,
    email_id: &str,
    envelope: &serde_json::Value,
    on_success_field: Option<(&'static str, serde_json::Value)>,
) -> Invocation {
    let mut submission_args = serde_json::Map::new();
    submission_args.insert("accountId".to_owned(), serde_json::json!(account_id));
    submission_args.insert(
        "create".to_owned(),
        serde_json::json!({
            "sub0": {
                "identityId": identity_id,
                "emailId": email_id,
                "envelope": envelope
            }
        }),
    );
    if let Some((key, val)) = on_success_field {
        submission_args.insert(key.to_owned(), val);
    }
    Invocation::new(
        "EmailSubmission/set",
        serde_json::Value::Object(submission_args),
        "sub0",
    )
}

fn parse_submission_response(
    resp: &JmapResponse,
    call_id: &str,
) -> DriverResult<EmailSubmissionSetResponse> {
    let Some(inv) = resp.find_call(call_id) else {
        return Err(DriverError::AmbiguousSend {
            reason: format!("JMAP response omitted EmailSubmission/set call '{call_id}'"),
        });
    };
    if inv.name() == "error" {
        let err: JmapMethodError =
            serde_json::from_value(inv.args().clone()).unwrap_or(JmapMethodError {
                error_type: "unknown".to_owned(),
                description: Some(inv.args().to_string()),
                limit: None,
            });
        if matches!(
            err.error_type.as_str(),
            "serverFail" | "serverUnavailable" | "serverPartialFail" | "unknown"
        ) {
            return Err(DriverError::AmbiguousSend {
                reason: format!(
                    "JMAP EmailSubmission/set returned server error '{}': {}",
                    err.error_type,
                    err.description.as_deref().unwrap_or("no description")
                ),
            });
        }
        return Err(map_method_error("EmailSubmission/set", &err));
    }
    if inv.name() != "EmailSubmission/set" {
        return Err(DriverError::AmbiguousSend {
            reason: format!(
                "unexpected JMAP method '{}' for EmailSubmission/set call '{call_id}'",
                inv.name()
            ),
        });
    }
    serde_json::from_value(inv.args().clone()).map_err(|err| DriverError::AmbiguousSend {
        reason: format!("failed to parse JMAP EmailSubmission/set response: {err}"),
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

    #[test]
    fn ensure_auto_submitted_stamps_only_when_missing_in_headers() {
        let raw =
            Bytes::from_static(b"From: bot@example.com\r\nSubject: Hi\r\n\r\nAuto-Submitted: no");
        let stamped = ensure_auto_submitted_header(raw);
        let text = String::from_utf8_lossy(&stamped);
        assert!(text.starts_with("Auto-Submitted: auto-generated\r\n"));

        // Idempotent when already present in header block (case-insensitive).
        let already = Bytes::from_static(
            b"From: bot@example.com\r\nauto-submitted: auto-replied\r\n\r\nBody",
        );
        let untouched = ensure_auto_submitted_header(already.clone());
        assert_eq!(untouched, already);
    }
}
