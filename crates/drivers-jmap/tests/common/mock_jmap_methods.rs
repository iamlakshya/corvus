#![allow(clippy::expect_used, clippy::unwrap_used, dead_code)]

//! RFC 8620 / RFC 8621 JMAP method execution handlers for the in-process mock server.

use std::collections::BTreeMap;

use chrono::{Duration, Utc};
use serde_json::{Value, json};

use super::mock_jmap::{MockJmapState, RecordedSubmission};

pub fn execute_jmap_calls(st: &mut MockJmapState, calls: &[Value]) -> Vec<u8> {
    let mut responses: Vec<Value> = Vec::new();
    let mut created_ids: BTreeMap<String, String> = BTreeMap::new();

    for call in calls {
        let method = call.get(0).and_then(Value::as_str).unwrap_or_default();
        let mut args = call.get(1).cloned().unwrap_or_else(|| json!({}));
        let call_id = call.get(2).and_then(Value::as_str).unwrap_or("c0");

        resolve_result_references(&mut args, &responses);

        let resp = match method {
            "Mailbox/get" => handle_mailbox_get(st, &args),
            "Mailbox/changes" => handle_mailbox_changes(st),
            "Mailbox/set" => handle_mailbox_set(st, &args, &mut created_ids),
            "Email/query" => handle_email_query(st, &args),
            "Email/changes" => handle_email_changes(st),
            "Email/get" => handle_email_get(st, &args),
            "Email/set" => handle_email_set(st, &args),
            "Email/import" => handle_email_import(st, &args, &mut created_ids),
            "Identity/get" => json!([
                "Identity/get",
                { "accountId": st.account_id, "state": "id-s1", "list": st.identities, "notFound": [] },
                call_id
            ]),
            "EmailSubmission/set" => handle_submission_set(st, &args, &created_ids),
            _ => json!(["error", { "type": "unknownMethod" }, call_id]),
        };

        let mut arr = resp.as_array().cloned().unwrap_or_default();
        if arr.len() >= 3 {
            arr[2] = json!(call_id);
        }
        responses.push(Value::Array(arr));
    }

    serde_json::to_vec(&json!({
        "methodResponses": responses,
        "createdIds": created_ids,
        "sessionState": st.session_state
    }))
    .unwrap()
}

fn resolve_result_references(args: &mut Value, previous_responses: &[Value]) {
    let Some(obj) = args.as_object_mut() else {
        return;
    };
    let ref_keys: Vec<String> = obj.keys().filter(|k| k.starts_with('#')).cloned().collect();
    for ref_key in ref_keys {
        let Some(ref_val) = obj.remove(&ref_key) else {
            continue;
        };
        let result_of = ref_val
            .get("resultOf")
            .and_then(Value::as_str)
            .unwrap_or("");
        let path = ref_val.get("path").and_then(Value::as_str).unwrap_or("");
        if let Some(prev) = previous_responses
            .iter()
            .find(|r| r.get(2).and_then(Value::as_str) == Some(result_of))
            && let Some(resolved) = prev.get(1).and_then(|body| body.pointer(path))
        {
            obj.insert(ref_key.trim_start_matches('#').to_owned(), resolved.clone());
        }
    }
}

fn handle_mailbox_get(st: &MockJmapState, args: &Value) -> Value {
    let list: Vec<Value> = match args.get("ids").and_then(Value::as_array) {
        Some(ids) => ids
            .iter()
            .filter_map(|v| v.as_str().and_then(|id| st.mailboxes.get(id)).cloned())
            .collect(),
        None => st.mailboxes.values().cloned().collect(),
    };
    json!(["Mailbox/get", {
        "accountId": st.account_id,
        "state": st.mailbox_state,
        "list": list,
        "notFound": []
    }, ""])
}

fn handle_mailbox_changes(st: &mut MockJmapState) -> Value {
    if st.force_cannot_calculate_mailbox_changes {
        st.force_cannot_calculate_mailbox_changes = false;
        return json!(["error", { "type": "cannotCalculateChanges" }, ""]);
    }
    json!(["Mailbox/changes", {
        "accountId": st.account_id,
        "oldState": st.mailbox_state,
        "newState": st.mailbox_state,
        "hasMoreChanges": false,
        "created": [],
        "updated": [],
        "destroyed": []
    }, ""])
}

fn handle_mailbox_set(
    st: &mut MockJmapState,
    args: &Value,
    created_ids: &mut BTreeMap<String, String>,
) -> Value {
    let mut created = serde_json::Map::new();
    let mut updated = serde_json::Map::new();
    let mut destroyed = Vec::new();
    let mut not_destroyed = serde_json::Map::new();

    if let Some(map) = args.get("create").and_then(Value::as_object) {
        for (cid, spec) in map {
            st.next_id_seq += 1;
            let new_id = format!("mbx-{}", st.next_id_seq);
            created_ids.insert(cid.clone(), new_id.clone());
            let mut obj = spec.clone();
            if let Some(o) = obj.as_object_mut() {
                o.insert("id".to_owned(), json!(new_id));
                o.entry("totalEmails".to_owned()).or_insert(json!(0));
                o.entry("unreadEmails".to_owned()).or_insert(json!(0));
                o.entry("isSubscribed".to_owned()).or_insert(json!(true));
            }
            st.mailboxes.insert(new_id.clone(), obj);
            created.insert(cid.clone(), json!({ "id": new_id }));
        }
    }

    if let Some(map) = args.get("update").and_then(Value::as_object) {
        for (id, patch) in map {
            if let Some(existing) = st.mailboxes.get_mut(id)
                && let (Some(target), Some(p)) = (existing.as_object_mut(), patch.as_object())
            {
                for (k, v) in p {
                    target.insert(k.clone(), v.clone());
                }
                updated.insert(id.clone(), Value::Null);
            }
        }
    }

    if let Some(list) = args.get("destroy").and_then(Value::as_array) {
        for v in list {
            if let Some(id) = v.as_str() {
                if st.mailboxes.remove(id).is_some() {
                    destroyed.push(id.to_owned());
                } else {
                    not_destroyed.insert(id.to_owned(), json!({ "type": "notFound" }));
                }
            }
        }
    }

    json!(["Mailbox/set", {
        "accountId": st.account_id,
        "oldState": st.mailbox_state,
        "newState": st.mailbox_state,
        "created": created,
        "updated": updated,
        "destroyed": destroyed,
        "notDestroyed": not_destroyed
    }, ""])
}

fn handle_email_query(st: &mut MockJmapState, args: &Value) -> Value {
    st.recorded_queries.push(args.clone());
    let mut ids: Vec<String> = st.emails.keys().cloned().collect();
    if let Some(filter) = args.get("filter") {
        ids.retain(|id| {
            st.emails
                .get(id)
                .is_some_and(|eml| matches_mock_filter(eml, filter))
        });
    }
    let total = ids.len() as u64;
    let pos = args.get("position").and_then(Value::as_u64).unwrap_or(0) as usize;
    let lim = args.get("limit").and_then(Value::as_u64).unwrap_or(50) as usize;
    let slice: Vec<String> = ids.into_iter().skip(pos).take(lim).collect();
    let reported_pos = if st.force_stuck_query_position {
        0
    } else {
        pos
    };
    json!(["Email/query", {
        "accountId": st.account_id,
        "queryState": "q-s1",
        "canCalculateChanges": true,
        "position": reported_pos,
        "total": total,
        "ids": slice
    }, ""])
}

fn matches_mock_filter(eml: &Value, filter: &Value) -> bool {
    if let Some(op) = filter.get("operator").and_then(Value::as_str) {
        let conds = filter
            .get("conditions")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        return match op {
            "AND" => conds.iter().all(|c| matches_mock_filter(eml, c)),
            "OR" => conds.iter().any(|c| matches_mock_filter(eml, c)),
            "NOT" => !conds.iter().any(|c| matches_mock_filter(eml, c)),
            _ => true,
        };
    }
    if let Some(from_q) = filter.get("from").and_then(Value::as_str) {
        let matched = eml
            .get("from")
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter().any(|a| {
                    a.get("email").and_then(Value::as_str).is_some_and(|e| {
                        e.to_ascii_lowercase()
                            .contains(&from_q.to_ascii_lowercase())
                    })
                })
            });
        if !matched {
            return false;
        }
    }
    if let Some(kw) = filter.get("notKeyword").and_then(Value::as_str)
        && eml
            .get("keywords")
            .and_then(|k| k.get(kw))
            .and_then(Value::as_bool)
            == Some(true)
    {
        return false;
    }
    if let Some(kw) = filter.get("hasKeyword").and_then(Value::as_str)
        && eml
            .get("keywords")
            .and_then(|k| k.get(kw))
            .and_then(Value::as_bool)
            != Some(true)
    {
        return false;
    }
    if let Some(excluded) = filter.get("inMailboxOtherThan").and_then(Value::as_array)
        && let Some(mbx_ids) = eml.get("mailboxIds").and_then(Value::as_object)
    {
        for ex in excluded.iter().filter_map(Value::as_str) {
            if mbx_ids.get(ex).and_then(Value::as_bool) == Some(true) {
                return false;
            }
        }
    }
    true
}

fn handle_email_changes(st: &mut MockJmapState) -> Value {
    if st.force_cannot_calculate_email_changes {
        st.force_cannot_calculate_email_changes = false;
        return json!(["error", {
            "type": "cannotCalculateChanges",
            "description": "state expired"
        }, ""]);
    }
    if st.force_stuck_email_changes {
        return json!(["Email/changes", {
            "accountId": st.account_id,
            "oldState": st.email_state,
            "newState": st.email_state,
            "hasMoreChanges": true,
            "created": [],
            "updated": [],
            "destroyed": []
        }, ""]);
    }
    let old_state = st.email_state.clone();
    let new_state = format!("{old_state}-next");
    st.email_state = new_state.clone();
    let created = std::mem::take(&mut st.email_changes_created);
    let updated = std::mem::take(&mut st.email_changes_updated);
    let destroyed = std::mem::take(&mut st.email_changes_destroyed);
    json!(["Email/changes", {
        "accountId": st.account_id,
        "oldState": old_state,
        "newState": new_state,
        "hasMoreChanges": false,
        "created": created,
        "updated": updated,
        "destroyed": destroyed
    }, ""])
}

fn handle_email_get(st: &mut MockJmapState, args: &Value) -> Value {
    let ids: Vec<String> = args
        .get("ids")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();

    st.recorded_email_get_batch_sizes.push(ids.len());
    if st.max_objects_in_get > 0 && (ids.len() as u64) > st.max_objects_in_get {
        return json!(["error", {
            "type": "tooLarge",
            "description": format!("requested {} > maxObjectsInGet {}", ids.len(), st.max_objects_in_get)
        }, ""]);
    }

    let mut list = Vec::new();
    let mut not_found = Vec::new();
    for id in ids {
        if let Some(eml) = st.emails.get(&id) {
            list.push(eml.clone());
        } else {
            not_found.push(id);
        }
    }
    json!(["Email/get", {
        "accountId": st.account_id,
        "state": st.email_state,
        "list": list,
        "notFound": not_found
    }, ""])
}

fn handle_email_set(st: &mut MockJmapState, args: &Value) -> Value {
    let mut updated = serde_json::Map::new();
    let mut not_updated = serde_json::Map::new();
    let mut destroyed = Vec::new();
    let mut not_destroyed = serde_json::Map::new();

    if let Some(upd_map) = args.get("update").and_then(Value::as_object) {
        for (id, patch) in upd_map {
            if let Some(eml) = st.emails.get_mut(id) {
                apply_email_patch_to_mock(eml, patch);
                updated.insert(id.clone(), Value::Null);
            } else {
                not_updated.insert(id.clone(), json!({ "type": "notFound" }));
            }
        }
    }

    if let Some(del_ids) = args.get("destroy").and_then(Value::as_array) {
        for id in del_ids.iter().filter_map(Value::as_str) {
            if st.emails.remove(id).is_some() {
                destroyed.push(id.to_owned());
            } else {
                not_destroyed.insert(id.to_owned(), json!({ "type": "notFound" }));
            }
        }
    }

    st.email_state = format!("{}-m", st.email_state);
    json!(["Email/set", {
        "accountId": st.account_id,
        "oldState": st.email_state,
        "newState": st.email_state,
        "updated": updated,
        "notUpdated": not_updated,
        "destroyed": destroyed,
        "notDestroyed": not_destroyed
    }, ""])
}

fn apply_email_patch_to_mock(eml: &mut Value, patch: &Value) {
    let Some(patch_obj) = patch.as_object() else {
        return;
    };
    for (k, v) in patch_obj {
        if let Some(kw_raw) = k.strip_prefix("keywords/") {
            let kw = unescape_json_pointer(kw_raw);
            let kws = eml
                .as_object_mut()
                .unwrap()
                .entry("keywords")
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .unwrap();
            if v.is_null() {
                kws.remove(&kw);
            } else {
                kws.insert(kw, v.clone());
            }
        } else if let Some(mbx_raw) = k.strip_prefix("mailboxIds/") {
            let mbx = unescape_json_pointer(mbx_raw);
            let mbxs = eml
                .as_object_mut()
                .unwrap()
                .entry("mailboxIds")
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .unwrap();
            if v.is_null() {
                mbxs.remove(&mbx);
            } else {
                mbxs.insert(mbx, v.clone());
            }
        }
    }
}

fn unescape_json_pointer(s: &str) -> String {
    s.replace("~1", "/").replace("~0", "~")
}

fn handle_email_import(
    st: &mut MockJmapState,
    args: &Value,
    created_ids: &mut BTreeMap<String, String>,
) -> Value {
    let mut created = serde_json::Map::new();
    let mut not_created = serde_json::Map::new();

    if let Some(emails) = args.get("emails").and_then(Value::as_object) {
        for (cid, spec) in emails {
            let blob_id = spec.get("blobId").and_then(Value::as_str).unwrap_or("");
            if !st.blobs.contains_key(blob_id) {
                not_created.insert(cid.clone(), json!({ "type": "blobNotFound" }));
                continue;
            }
            st.next_id_seq += 1;
            let new_id = format!("eml-{}", st.next_id_seq);
            created_ids.insert(cid.clone(), new_id.clone());
            st.emails.insert(
                new_id.clone(),
                json!({
                    "id": new_id,
                    "blobId": blob_id,
                    "threadId": format!("thd-{}", st.next_id_seq),
                    "mailboxIds": spec.get("mailboxIds").cloned().unwrap_or_else(|| json!({})),
                    "keywords": spec.get("keywords").cloned().unwrap_or_else(|| json!({})),
                    "size": st.blobs.get(blob_id).map_or(0, Vec::len),
                    "receivedAt": Utc::now().to_rfc3339()
                }),
            );
            created.insert(cid.clone(), json!({ "id": new_id, "blobId": blob_id }));
        }
    }

    st.email_state = format!("{}-i", st.email_state);
    json!(["Email/import", {
        "accountId": st.account_id,
        "oldState": st.email_state,
        "newState": st.email_state,
        "created": created,
        "notCreated": not_created
    }, ""])
}

fn handle_submission_set(
    st: &mut MockJmapState,
    args: &Value,
    created_ids: &BTreeMap<String, String>,
) -> Value {
    let mut created = serde_json::Map::new();
    let mut updated = serde_json::Map::new();
    let mut not_updated = serde_json::Map::new();

    if let Some(create_map) = args.get("create").and_then(Value::as_object) {
        for (cid, spec) in create_map {
            st.next_id_seq += 1;
            let sub_id = format!("sub-{}", st.next_id_seq);
            let identity_id = spec
                .get("identityId")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let raw_email_id = spec
                .get("emailId")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let email_id = raw_email_id
                .strip_prefix('#')
                .and_then(|k| created_ids.get(k))
                .cloned()
                .unwrap_or_else(|| raw_email_id.to_owned());

            let mail_from = spec
                .pointer("/envelope/mailFrom/email")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let hold_for = spec
                .pointer("/envelope/mailFrom/parameters/HOLDFOR")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<u32>().ok());

            let undo_status = if hold_for.is_some() {
                "pending".to_owned()
            } else {
                "final".to_owned()
            };
            let send_at = Utc::now() + Duration::seconds(i64::from(hold_for.unwrap_or(0)));

            let ref_key = format!("#{cid}");
            if let Some(upd_patch) = args
                .get("onSuccessUpdateEmail")
                .and_then(|m| m.get(&ref_key))
                && let Some(eml) = st.emails.get_mut(&email_id)
            {
                apply_email_patch_to_mock(eml, upd_patch);
            }
            if let Some(destroy_arr) = args.get("onSuccessDestroyEmail").and_then(Value::as_array)
                && destroy_arr.iter().any(|v| v.as_str() == Some(&ref_key))
            {
                st.emails.remove(&email_id);
            }

            st.submissions.insert(
                sub_id.clone(),
                RecordedSubmission {
                    submission_id: sub_id.clone(),
                    identity_id,
                    email_id,
                    mail_from,
                    hold_for_secs: hold_for,
                    undo_status: undo_status.clone(),
                },
            );
            created.insert(
                cid.clone(),
                json!({
                    "id": sub_id,
                    "undoStatus": undo_status,
                    "sendAt": send_at.to_rfc3339()
                }),
            );
        }
    }

    if let Some(update_map) = args.get("update").and_then(Value::as_object) {
        for (sub_id, patch) in update_map {
            let req_status = patch.get("undoStatus").and_then(Value::as_str);
            if let Some(sub) = st.submissions.get_mut(sub_id) {
                if req_status == Some("canceled") && sub.undo_status == "pending" {
                    sub.undo_status = "canceled".to_owned();
                    updated.insert(sub_id.clone(), Value::Null);
                } else {
                    not_updated.insert(sub_id.clone(), json!({ "type": "cannotUnsend" }));
                }
            } else {
                not_updated.insert(sub_id.clone(), json!({ "type": "notFound" }));
            }
        }
    }

    json!(["EmailSubmission/set", {
        "accountId": st.account_id,
        "oldState": "sub-s1",
        "newState": "sub-s2",
        "created": created,
        "updated": updated,
        "notUpdated": not_updated
    }, ""])
}
