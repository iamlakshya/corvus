//! ETag conflict resolution (`412 Precondition Failed`) via three-way merge
//! (`base` vs `local` vs `remote`).
//!
//! Disjoint field edits merge automatically with zero user interruption. True
//! conflicting edits on the same field are never silently overwritten: they
//! produce a [`ContactConflict`] with structured [`FieldConflict`] diffs and
//! mark `has_conflict = true` until resolved via [`ConflictResolutionStrategy`].

use chrono::{DateTime, Utc};
use core_model::{ContactConflict, ContactValueLine, SavedContact};
use serde::{Deserialize, Serialize};

/// Operator/caller strategy for resolving a captured [`ContactConflict`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictResolutionStrategy {
    /// Keep the local snapshot's edits and rebase onto the remote ETag.
    LocalWins,
    /// Accept the remote server snapshot as authoritative.
    RemoteWins,
    /// Apply an explicit manually merged contact snapshot, adopting the remote ETag.
    ManualMerge(Box<SavedContact>),
}

/// Structured per-field conflict diff exposed to API/UI/MCP callers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldConflict {
    pub field: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_value: Option<String>,
}

/// Outcome of executing a three-way contact merge after an HTTP `412 Precondition Failed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThreeWayMergeOutcome {
    /// All differences between `local` and `remote` were disjoint (or identical)
    /// and merged automatically without data loss.
    CleanMerge {
        merged: Box<SavedContact>,
        auto_merged_fields: Vec<String>,
    },
    /// At least one field was modified divergently by both sides. Silent overwrite
    /// is forbidden; `has_conflict` is set to `true` and structured diffs are returned.
    Conflict {
        conflict: Box<ContactConflict>,
        field_conflicts: Vec<FieldConflict>,
        merged_non_conflicting: Box<SavedContact>,
    },
}

/// Performs a field-by-field three-way merge between `base` (last known common
/// ancestor, if available), `local` (pending local edit), and `remote` (latest
/// upstream state returned on `412 Precondition Failed`).
#[must_use]
pub fn three_way_merge(
    base: Option<&SavedContact>,
    local: &SavedContact,
    remote: &SavedContact,
    detected_at: DateTime<Utc>,
) -> ThreeWayMergeOutcome {
    let mut field_conflicts: Vec<FieldConflict> = Vec::new();
    let mut auto_merged_fields: Vec<String> = Vec::new();

    let full_name = merge_required_string(
        "full_name",
        base.map(|b| b.full_name.as_str()),
        &local.full_name,
        &remote.full_name,
        &mut auto_merged_fields,
        &mut field_conflicts,
    );
    let given_name = merge_opt_string(
        "given_name",
        base.map(|b| b.given_name.as_deref()),
        local.given_name.as_deref(),
        remote.given_name.as_deref(),
        &mut auto_merged_fields,
        &mut field_conflicts,
    );
    let family_name = merge_opt_string(
        "family_name",
        base.map(|b| b.family_name.as_deref()),
        local.family_name.as_deref(),
        remote.family_name.as_deref(),
        &mut auto_merged_fields,
        &mut field_conflicts,
    );
    let nickname = merge_opt_string(
        "nickname",
        base.map(|b| b.nickname.as_deref()),
        local.nickname.as_deref(),
        remote.nickname.as_deref(),
        &mut auto_merged_fields,
        &mut field_conflicts,
    );
    let organization = merge_opt_string(
        "organization",
        base.map(|b| b.organization.as_deref()),
        local.organization.as_deref(),
        remote.organization.as_deref(),
        &mut auto_merged_fields,
        &mut field_conflicts,
    );
    let title = merge_opt_string(
        "title",
        base.map(|b| b.title.as_deref()),
        local.title.as_deref(),
        remote.title.as_deref(),
        &mut auto_merged_fields,
        &mut field_conflicts,
    );
    let notes = merge_opt_string(
        "notes",
        base.map(|b| b.notes.as_deref()),
        local.notes.as_deref(),
        remote.notes.as_deref(),
        &mut auto_merged_fields,
        &mut field_conflicts,
    );
    let photo_blob_sha256 = merge_opt_string(
        "photo_blob_sha256",
        base.map(|b| b.photo_blob_sha256.as_deref()),
        local.photo_blob_sha256.as_deref(),
        remote.photo_blob_sha256.as_deref(),
        &mut auto_merged_fields,
        &mut field_conflicts,
    );

    let groups = merge_groups(
        base.map(|b| b.groups.as_slice()),
        &local.groups,
        &remote.groups,
        &mut auto_merged_fields,
    );
    let values = merge_value_lines(
        base.map(|b| b.values.as_slice()),
        &local.values,
        &remote.values,
        &mut auto_merged_fields,
        &mut field_conflicts,
    );

    let has_conflict = !field_conflicts.is_empty();

    let merged = SavedContact {
        id: local.id,
        address_book_id: local.address_book_id,
        account_id: local.account_id,
        uid: local.uid.clone(),
        full_name,
        given_name,
        family_name,
        nickname,
        organization,
        title,
        notes,
        values,
        groups,
        photo_blob_sha256,
        // Adopt remote ETag so the next upstream `If-Match` CAS push can proceed.
        etag: remote.etag.clone().or_else(|| local.etag.clone()),
        has_conflict,
        created_at: local.created_at,
        updated_at: detected_at,
    };

    if has_conflict {
        let mut local_snap = local.clone();
        local_snap.has_conflict = true;
        let conflict = ContactConflict {
            contact_id: local.id,
            account_id: local.account_id,
            local_etag: local.etag.clone(),
            remote_etag: remote.etag.clone(),
            local_snapshot: local_snap,
            remote_snapshot: remote.clone(),
            detected_at,
        };
        ThreeWayMergeOutcome::Conflict {
            conflict: Box::new(conflict),
            field_conflicts,
            merged_non_conflicting: Box::new(merged),
        }
    } else {
        ThreeWayMergeOutcome::CleanMerge {
            merged: Box::new(merged),
            auto_merged_fields,
        }
    }
}

/// Applies an explicit [`ConflictResolutionStrategy`] to a persisted [`ContactConflict`],
/// clearing `has_conflict` and adopting the remote ETag for subsequent CAS writes.
#[must_use]
pub fn apply_resolution(
    conflict: &ContactConflict,
    strategy: ConflictResolutionStrategy,
    now: DateTime<Utc>,
) -> SavedContact {
    let mut resolved = match strategy {
        ConflictResolutionStrategy::LocalWins => conflict.local_snapshot.clone(),
        ConflictResolutionStrategy::RemoteWins => {
            let mut r = conflict.remote_snapshot.clone();
            r.id = conflict.contact_id;
            r.account_id = conflict.account_id;
            r.address_book_id = conflict.local_snapshot.address_book_id;
            r
        }
        ConflictResolutionStrategy::ManualMerge(mut custom) => {
            custom.id = conflict.contact_id;
            custom.account_id = conflict.account_id;
            custom.address_book_id = conflict.local_snapshot.address_book_id;
            custom.created_at = conflict.local_snapshot.created_at;
            *custom
        }
    };
    resolved.etag = conflict
        .remote_etag
        .clone()
        .or_else(|| conflict.remote_snapshot.etag.clone())
        .or_else(|| conflict.local_etag.clone());
    resolved.has_conflict = false;
    resolved.updated_at = now;
    resolved
}

fn merge_required_string(
    field: &str,
    base: Option<&str>,
    local: &str,
    remote: &str,
    auto_merged: &mut Vec<String>,
    conflicts: &mut Vec<FieldConflict>,
) -> String {
    if local == remote {
        return local.to_owned();
    }
    if let Some(b) = base {
        if local == b {
            auto_merged.push(field.to_owned());
            return remote.to_owned();
        }
        if remote == b {
            auto_merged.push(field.to_owned());
            return local.to_owned();
        }
    }
    conflicts.push(FieldConflict {
        field: field.to_owned(),
        base_value: base.map(ToOwned::to_owned),
        local_value: Some(local.to_owned()),
        remote_value: Some(remote.to_owned()),
    });
    local.to_owned()
}

fn merge_opt_string(
    field: &str,
    base: Option<Option<&str>>,
    local: Option<&str>,
    remote: Option<&str>,
    auto_merged: &mut Vec<String>,
    conflicts: &mut Vec<FieldConflict>,
) -> Option<String> {
    if local == remote {
        return local.map(ToOwned::to_owned);
    }
    if let Some(b) = base {
        if local == b {
            auto_merged.push(field.to_owned());
            return remote.map(ToOwned::to_owned);
        }
        if remote == b {
            auto_merged.push(field.to_owned());
            return local.map(ToOwned::to_owned);
        }
    }
    conflicts.push(FieldConflict {
        field: field.to_owned(),
        base_value: base.flatten().map(ToOwned::to_owned),
        local_value: local.map(ToOwned::to_owned),
        remote_value: remote.map(ToOwned::to_owned),
    });
    local.map(ToOwned::to_owned)
}

/// Set-level 3-way merge for contact groups/categories:
/// retains items surviving both sides and adds disjoint additions from either side.
fn merge_groups(
    base: Option<&[String]>,
    local: &[String],
    remote: &[String],
    auto_merged: &mut Vec<String>,
) -> Vec<String> {
    if groups_set_equal(local, remote) {
        return local.to_vec();
    }
    let Some(base_slice) = base else {
        // Without a common ancestor, union both sets so neither side's groups are lost.
        let mut out = local.to_vec();
        for g in remote {
            if !contains_ci(&out, g) {
                out.push(g.clone());
            }
        }
        auto_merged.push("groups".to_owned());
        return out;
    };

    let mut out = Vec::new();
    // Keep base items not deleted by either side.
    for g in base_slice {
        if contains_ci(local, g) && contains_ci(remote, g) && !contains_ci(&out, g) {
            out.push(g.clone());
        }
    }
    // Add items newly introduced by local.
    for g in local {
        if !contains_ci(base_slice, g) && !contains_ci(&out, g) {
            out.push(g.clone());
        }
    }
    // Add items newly introduced by remote.
    for g in remote {
        if !contains_ci(base_slice, g) && !contains_ci(&out, g) {
            out.push(g.clone());
        }
    }
    auto_merged.push("groups".to_owned());
    out
}

fn merge_value_lines(
    base: Option<&[ContactValueLine]>,
    local: &[ContactValueLine],
    remote: &[ContactValueLine],
    auto_merged: &mut Vec<String>,
    conflicts: &mut Vec<FieldConflict>,
) -> Vec<ContactValueLine> {
    if local == remote {
        return local.to_vec();
    }
    let Some(base_slice) = base else {
        if local.is_empty() {
            auto_merged.push("values".to_owned());
            return remote.to_vec();
        }
        if remote.is_empty() {
            auto_merged.push("values".to_owned());
            return local.to_vec();
        }
        conflicts.push(FieldConflict {
            field: "values".to_owned(),
            base_value: None,
            local_value: Some(summarize_values(local)),
            remote_value: Some(summarize_values(remote)),
        });
        return local.to_vec();
    };

    if local == base_slice {
        auto_merged.push("values".to_owned());
        return remote.to_vec();
    }
    if remote == base_slice {
        auto_merged.push("values".to_owned());
        return local.to_vec();
    }

    // Set-level 3-way merge of value lines:
    // - Disjoint additions/deletions across different `(kind, value)` entries merge cleanly.
    // - If both sides modified the metadata (label / primary) of the same `(kind, value)`
    //   differently, flag a structured `FieldConflict`.
    let mut out: Vec<ContactValueLine> = Vec::new();

    for b in base_slice {
        let in_local = find_value_by_key(local, b);
        let in_remote = find_value_by_key(remote, b);
        match (in_local, in_remote) {
            (Some(l), Some(r)) => {
                if l == r {
                    out.push(l.clone());
                } else if l == b {
                    out.push(r.clone());
                } else if r == b {
                    out.push(l.clone());
                } else {
                    conflicts.push(FieldConflict {
                        field: format!("values.{:?}:{}", b.kind, b.value),
                        base_value: Some(format_value_summary(b)),
                        local_value: Some(format_value_summary(l)),
                        remote_value: Some(format_value_summary(r)),
                    });
                    out.push(l.clone());
                }
            }
            (Some(l), None) => {
                if l != b {
                    // Local edited while remote deleted -> true modify/delete conflict.
                    conflicts.push(FieldConflict {
                        field: format!("values.{:?}:{}", b.kind, b.value),
                        base_value: Some(format_value_summary(b)),
                        local_value: Some(format_value_summary(l)),
                        remote_value: None,
                    });
                    out.push(l.clone());
                }
                // Otherwise remote deleted an untouched base entry -> honor deletion.
            }
            (None, Some(r)) => {
                if r != b {
                    // Remote edited while local deleted -> true modify/delete conflict.
                    conflicts.push(FieldConflict {
                        field: format!("values.{:?}:{}", b.kind, b.value),
                        base_value: Some(format_value_summary(b)),
                        local_value: None,
                        remote_value: Some(format_value_summary(r)),
                    });
                    out.push(r.clone());
                }
            }
            (None, None) => {}
        }
    }

    // Add newly created local entries.
    for l in local {
        if find_value_by_key(base_slice, l).is_none() && find_value_by_key(&out, l).is_none() {
            if let Some(r) = find_value_by_key(remote, l)
                && r != l
            {
                conflicts.push(FieldConflict {
                    field: format!("values.{:?}:{}", l.kind, l.value),
                    base_value: None,
                    local_value: Some(format_value_summary(l)),
                    remote_value: Some(format_value_summary(r)),
                });
            }
            out.push(l.clone());
        }
    }

    // Add newly created remote entries that don't collide with local additions.
    for r in remote {
        if find_value_by_key(base_slice, r).is_none() && find_value_by_key(&out, r).is_none() {
            out.push(r.clone());
        }
    }

    auto_merged.push("values".to_owned());
    out
}

fn find_value_by_key<'a>(
    slice: &'a [ContactValueLine],
    needle: &ContactValueLine,
) -> Option<&'a ContactValueLine> {
    slice
        .iter()
        .find(|v| v.kind == needle.kind && v.value.trim().eq_ignore_ascii_case(needle.value.trim()))
}

fn format_value_summary(v: &ContactValueLine) -> String {
    format!(
        "{:?}={} (label={:?}, primary={})",
        v.kind, v.value, v.label, v.is_primary
    )
}

fn summarize_values(vals: &[ContactValueLine]) -> String {
    vals.iter()
        .map(format_value_summary)
        .collect::<Vec<_>>()
        .join("; ")
}

fn contains_ci(list: &[String], needle: &str) -> bool {
    let trimmed = needle.trim();
    list.iter().any(|s| s.trim().eq_ignore_ascii_case(trimmed))
}

fn groups_set_equal(a: &[String], b: &[String]) -> bool {
    a.iter().all(|x| contains_ci(b, x)) && b.iter().all(|x| contains_ci(a, x))
}
