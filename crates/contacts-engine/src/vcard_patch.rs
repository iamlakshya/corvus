//! Surgical Line-Indexed vCard Patcher.
//!
//! Operates directly on [`VcardDocument::lines`] (`Vec<RawVcardLine>`), mutating
//! **only** properties whose semantic value changed between the original card and
//! `target: &SavedContact`. All untouched lines — including `X-*` extensions,
//! `ITEMn.X-ABLabel`, Apple/Nextcloud metadata, custom parameters, and original
//! line folding — are preserved **byte-for-byte**.
//!
//! When a replacement `PHOTO` is supplied, it is automatically resized to `<= 1600px`
//! and re-encoded as an EXIF-stripped JPEG via [`mime_context::shrink_contact_photo`].

use std::collections::{HashMap, HashSet};

use chrono::Utc;
use core_model::{ContactValueKind, ContactValueLine, SavedContact};
use mime_context::photo_shrink::ShrunkPhoto;

use crate::error::ContactsError;
use crate::vcard::{
    RawVcardLine, VcardDocument, VcardVersion, escape_vcard_value, fold_vcard_line,
    format_photo_line, format_value_line,
};

/// Result of applying a surgical line-indexed vCard patch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VcardPatchResult {
    /// Patched vCard text preserving all untouched lines byte-for-byte.
    pub vcard: String,
    /// Names of properties that were modified, inserted, or deleted.
    pub changed_properties: Vec<String>,
    /// Shrunk photo metadata when `new_photo_bytes` was processed.
    pub photo_shrunk: Option<ShrunkPhoto>,
}

/// Applies a surgical line-indexed patch to `original` so it reflects `target` (and optional
/// replacement `new_photo_bytes`), preserving every untouched line byte-for-byte.
pub fn patch_vcard(
    original: &VcardDocument,
    target: &SavedContact,
    new_photo_bytes: Option<&[u8]>,
) -> Result<VcardPatchResult, ContactsError> {
    let baseline = original
        .to_saved_contact(target.account_id, target.address_book_id, Utc::now())?
        .contact;

    let version = original.version;
    let le = &original.line_ending;
    let mut changed_properties: Vec<String> = Vec::new();

    // Indexed slots mirroring `original.lines`: `Some(raw_text)` keeps/replaces the line,
    // `None` deletes it. Newly added properties are appended right before `END:VCARD`.
    let mut slots: Vec<Option<String>> = original
        .lines
        .iter()
        .map(|l| Some(l.raw_text.clone()))
        .collect();
    let mut insertions: Vec<String> = Vec::new();

    // 1. FN
    if baseline.full_name != target.full_name {
        let new_line = fold_vcard_line(
            &format!("FN:{}", escape_vcard_value(&target.full_name, version)),
            le,
        );
        replace_or_insert_single(
            &original.lines,
            &mut slots,
            &mut insertions,
            "FN",
            Some(new_line),
        );
        changed_properties.push("FN".to_owned());
    }

    // 2. N (given_name / family_name)
    if baseline.family_name != target.family_name || baseline.given_name != target.given_name {
        let replacement = if target.family_name.is_some() || target.given_name.is_some() {
            let fam = target.family_name.as_deref().unwrap_or("");
            let giv = target.given_name.as_deref().unwrap_or("");
            Some(fold_vcard_line(
                &format!(
                    "N:{};{};;;",
                    escape_vcard_value(fam, version),
                    escape_vcard_value(giv, version)
                ),
                le,
            ))
        } else {
            None
        };
        replace_or_insert_single(
            &original.lines,
            &mut slots,
            &mut insertions,
            "N",
            replacement,
        );
        changed_properties.push("N".to_owned());
    }

    // 3. NICKNAME
    if baseline.nickname != target.nickname {
        let replacement = target
            .nickname
            .as_deref()
            .map(|n| fold_vcard_line(&format!("NICKNAME:{}", escape_vcard_value(n, version)), le));
        replace_or_insert_single(
            &original.lines,
            &mut slots,
            &mut insertions,
            "NICKNAME",
            replacement,
        );
        changed_properties.push("NICKNAME".to_owned());
    }

    // 4. ORG
    if baseline.organization != target.organization {
        let replacement = target
            .organization
            .as_deref()
            .map(|o| fold_vcard_line(&format!("ORG:{}", escape_vcard_value(o, version)), le));
        replace_or_insert_single(
            &original.lines,
            &mut slots,
            &mut insertions,
            "ORG",
            replacement,
        );
        changed_properties.push("ORG".to_owned());
    }

    // 5. TITLE
    if baseline.title != target.title {
        let replacement = target
            .title
            .as_deref()
            .map(|t| fold_vcard_line(&format!("TITLE:{}", escape_vcard_value(t, version)), le));
        replace_or_insert_single(
            &original.lines,
            &mut slots,
            &mut insertions,
            "TITLE",
            replacement,
        );
        changed_properties.push("TITLE".to_owned());
    }

    // 6. NOTE
    if baseline.notes != target.notes {
        let replacement = target
            .notes
            .as_deref()
            .map(|n| fold_vcard_line(&format!("NOTE:{}", escape_vcard_value(n, version)), le));
        replace_or_insert_single(
            &original.lines,
            &mut slots,
            &mut insertions,
            "NOTE",
            replacement,
        );
        changed_properties.push("NOTE".to_owned());
    }

    // 7. CATEGORIES
    if normalize_groups(&baseline.groups) != normalize_groups(&target.groups) {
        let replacement = if target.groups.is_empty() {
            None
        } else {
            let joined = target
                .groups
                .iter()
                .map(|g| escape_vcard_value(g, version))
                .collect::<Vec<_>>()
                .join(",");
            Some(fold_vcard_line(&format!("CATEGORIES:{joined}"), le))
        };
        replace_or_insert_single(
            &original.lines,
            &mut slots,
            &mut insertions,
            "CATEGORIES",
            replacement,
        );
        changed_properties.push("CATEGORIES".to_owned());
    }

    // 8. Multi-valued properties (EMAIL, TEL, ADR, URL, IMPP, X-SOCIALPROFILE)
    let mut removed_groups: HashSet<String> = HashSet::new();
    for (kind, prop_name) in [
        (ContactValueKind::Email, "EMAIL"),
        (ContactValueKind::Phone, "TEL"),
        (ContactValueKind::Address, "ADR"),
        (ContactValueKind::Url, "URL"),
        (ContactValueKind::Im, "IMPP"),
        (ContactValueKind::Social, "X-SOCIALPROFILE"),
    ] {
        let base_vals: Vec<&ContactValueLine> =
            baseline.values.iter().filter(|v| v.kind == kind).collect();
        let target_vals: Vec<&ContactValueLine> =
            target.values.iter().filter(|v| v.kind == kind).collect();

        if !value_slices_equal(&base_vals, &target_vals) {
            patch_multi_valued_property(
                &original.lines,
                &mut slots,
                &mut insertions,
                &mut removed_groups,
                prop_name,
                &base_vals,
                &target_vals,
                version,
                le,
            );
            changed_properties.push(prop_name.to_owned());
        }
    }

    // Remove orphaned `ITEMn.X-ABLabel` lines ONLY if every paired property in that
    // group was deleted and no surviving line references that group.
    if !removed_groups.is_empty() {
        let surviving_groups: HashSet<String> = original
            .lines
            .iter()
            .enumerate()
            .filter(|(idx, l)| slots[*idx].is_some() && l.name != "X-ABLABEL")
            .filter_map(|(_, l)| l.group.as_ref().map(|g| g.to_ascii_uppercase()))
            .collect();

        for (idx, line) in original.lines.iter().enumerate() {
            if line.name == "X-ABLABEL"
                && let Some(group) = &line.group
            {
                let upper = group.to_ascii_uppercase();
                if removed_groups.contains(&upper) && !surviving_groups.contains(&upper) {
                    slots[idx] = None;
                }
            }
        }
    }

    // 9. PHOTO (shrunk <= 1600px EXIF-stripped JPEG via `mime_context::shrink_contact_photo`)
    let mut photo_shrunk = None;
    if let Some(raw_photo) = new_photo_bytes {
        let shrunk = mime_context::shrink_contact_photo(raw_photo).map_err(|err| {
            ContactsError::PhotoProcessing {
                detail: err.to_string(),
            }
        })?;
        let line_str = fold_vcard_line(&format_photo_line(&shrunk.bytes, version), le);
        replace_or_insert_single(
            &original.lines,
            &mut slots,
            &mut insertions,
            "PHOTO",
            Some(line_str),
        );
        changed_properties.push("PHOTO".to_owned());
        photo_shrunk = Some(shrunk);
    }

    let vcard = assemble_patched_vcard(&original.lines, &slots, &insertions, le);

    Ok(VcardPatchResult {
        vcard,
        changed_properties,
        photo_shrunk,
    })
}

fn replace_or_insert_single(
    lines: &[RawVcardLine],
    slots: &mut [Option<String>],
    insertions: &mut Vec<String>,
    prop_name: &str,
    replacement: Option<String>,
) {
    let mut replaced_first = false;
    for (idx, line) in lines.iter().enumerate() {
        if line.name == prop_name {
            if !replaced_first {
                slots[idx] = replacement.clone();
                replaced_first = true;
            } else {
                slots[idx] = None;
            }
        }
    }
    if !replaced_first && let Some(new_line) = replacement {
        insertions.push(new_line);
    }
}

#[allow(clippy::too_many_arguments)]
fn patch_multi_valued_property(
    lines: &[RawVcardLine],
    slots: &mut [Option<String>],
    insertions: &mut Vec<String>,
    removed_groups: &mut HashSet<String>,
    prop_name: &str,
    base_vals: &[&ContactValueLine],
    target_vals: &[&ContactValueLine],
    version: VcardVersion,
    le: &str,
) {
    // Collect physical line indices belonging to `prop_name` in document order.
    let prop_indices: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, l)| l.name == prop_name)
        .map(|(idx, _)| idx)
        .collect();

    // Map each existing line index to its parsed baseline value (positional alignment).
    let mut unmatched_targets: Vec<bool> = vec![true; target_vals.len()];
    let mut kept_indices: HashMap<usize, bool> = HashMap::new();

    for (pos, &line_idx) in prop_indices.iter().enumerate() {
        if let Some(base_val) = base_vals.get(pos)
            && let Some(t_idx) = target_vals
                .iter()
                .enumerate()
                .position(|(ti, tv)| unmatched_targets[ti] && values_equal(base_val, tv))
        {
            // Exact unchanged entry: keep the original raw line byte-for-byte!
            unmatched_targets[t_idx] = false;
            kept_indices.insert(line_idx, true);
        } else {
            // Entry was modified or deleted; mark slot deleted and track group if any.
            slots[line_idx] = None;
            if let Some(group) = &lines[line_idx].group {
                removed_groups.insert(group.to_ascii_uppercase());
            }
        }
    }

    // For any target values that weren't matched to an untouched line, reuse vacated
    // line slots in-place when available, or append before `END:VCARD`.
    let vacated_slots: Vec<usize> = prop_indices
        .iter()
        .copied()
        .filter(|idx| !kept_indices.contains_key(idx))
        .collect();
    let mut vacate_iter = vacated_slots.into_iter();

    for (ti, tv) in target_vals.iter().enumerate() {
        if !unmatched_targets[ti] {
            continue;
        }
        let formatted = fold_vcard_line(&format_value_line(tv, version), le);
        if let Some(slot_idx) = vacate_iter.next() {
            slots[slot_idx] = Some(formatted);
        } else {
            insertions.push(formatted);
        }
    }
}

fn assemble_patched_vcard(
    lines: &[RawVcardLine],
    slots: &[Option<String>],
    insertions: &[String],
    le: &str,
) -> String {
    let end_idx = lines
        .iter()
        .rposition(|l| l.name == "END")
        .unwrap_or(lines.len());

    let mut out = String::new();
    for (idx, slot) in slots.iter().enumerate() {
        if idx == end_idx {
            for ins in insertions {
                out.push_str(ins);
                out.push_str(le);
            }
        }
        if let Some(raw) = slot {
            out.push_str(raw);
            out.push_str(le);
        }
    }
    if end_idx >= slots.len() {
        for ins in insertions {
            out.push_str(ins);
            out.push_str(le);
        }
    }
    out
}

fn normalize_groups(groups: &[String]) -> Vec<String> {
    let mut v: Vec<String> = groups
        .iter()
        .map(|g| g.trim().to_ascii_lowercase())
        .filter(|g| !g.is_empty())
        .collect();
    v.sort();
    v.dedup();
    v
}

fn values_equal(a: &ContactValueLine, b: &ContactValueLine) -> bool {
    a.kind == b.kind
        && a.is_primary == b.is_primary
        && a.value.trim() == b.value.trim()
        && normalize_opt_label(&a.label) == normalize_opt_label(&b.label)
}

fn value_slices_equal(a: &[&ContactValueLine], b: &[&ContactValueLine]) -> bool {
    a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| values_equal(x, y))
}

fn normalize_opt_label(label: &Option<String>) -> Option<String> {
    label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
}
