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
use crate::vcard::{RawVcardLine, VcardDocument, VcardVersion};
use crate::vcard_decode::{
    collect_group_labels, escape_vcard_value, fold_vcard_line, format_photo_line,
    format_value_line, raw_line_to_contact_value,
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

    let mut buf = VcardPatchBuffer::new(original);
    let mut changed_properties: Vec<String> = Vec::new();

    if baseline.full_name != target.full_name {
        let new_line = buf.fold(&format!(
            "FN:{}",
            escape_vcard_value(&target.full_name, buf.version)
        ));
        buf.replace_or_insert_single("FN", Some(new_line));
        changed_properties.push("FN".to_owned());
    }

    if baseline.family_name != target.family_name || baseline.given_name != target.given_name {
        let replacement = if target.family_name.is_some() || target.given_name.is_some() {
            let fam = target.family_name.as_deref().unwrap_or("");
            let giv = target.given_name.as_deref().unwrap_or("");
            Some(buf.fold(&format!(
                "N:{};{};;;",
                escape_vcard_value(fam, buf.version),
                escape_vcard_value(giv, buf.version)
            )))
        } else {
            None
        };
        buf.replace_or_insert_single("N", replacement);
        changed_properties.push("N".to_owned());
    }

    for (prop_name, base_val, target_val) in [
        ("NICKNAME", &baseline.nickname, &target.nickname),
        ("ORG", &baseline.organization, &target.organization),
        ("TITLE", &baseline.title, &target.title),
        ("NOTE", &baseline.notes, &target.notes),
    ] {
        if base_val != target_val {
            let replacement = target_val.as_deref().map(|v| {
                buf.fold(&format!(
                    "{prop_name}:{}",
                    escape_vcard_value(v, buf.version)
                ))
            });
            buf.replace_or_insert_single(prop_name, replacement);
            changed_properties.push(prop_name.to_owned());
        }
    }

    if normalize_groups(&baseline.groups) != normalize_groups(&target.groups) {
        let replacement = if target.groups.is_empty() {
            None
        } else {
            let joined = target
                .groups
                .iter()
                .map(|g| escape_vcard_value(g, buf.version))
                .collect::<Vec<_>>()
                .join(",");
            Some(buf.fold(&format!("CATEGORIES:{joined}")))
        };
        buf.replace_or_insert_single("CATEGORIES", replacement);
        changed_properties.push("CATEGORIES".to_owned());
    }

    let group_labels = collect_group_labels(&original.lines);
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
            buf.patch_multi_valued(&group_labels, prop_name, &target_vals);
            changed_properties.push(prop_name.to_owned());
        }
    }

    buf.prune_orphaned_group_labels();

    let mut photo_shrunk = None;
    if let Some(raw_photo) = new_photo_bytes {
        let shrunk = mime_context::shrink_contact_photo(raw_photo).map_err(|err| {
            ContactsError::PhotoProcessing {
                detail: err.to_string(),
            }
        })?;
        let line_str = buf.fold(&format_photo_line(&shrunk.bytes, buf.version));
        buf.replace_or_insert_single("PHOTO", Some(line_str));
        changed_properties.push("PHOTO".to_owned());
        photo_shrunk = Some(shrunk);
    }

    let vcard = buf.assemble();

    Ok(VcardPatchResult {
        vcard,
        changed_properties,
        photo_shrunk,
    })
}

struct VcardPatchBuffer<'a> {
    lines: &'a [RawVcardLine],
    slots: Vec<Option<String>>,
    insertions: Vec<String>,
    removed_groups: HashSet<String>,
    version: VcardVersion,
    line_ending: &'a str,
}

impl<'a> VcardPatchBuffer<'a> {
    fn new(original: &'a VcardDocument) -> Self {
        Self {
            lines: &original.lines,
            slots: original
                .lines
                .iter()
                .map(|l| Some(l.raw_text.clone()))
                .collect(),
            insertions: Vec::new(),
            removed_groups: HashSet::new(),
            version: original.version,
            line_ending: &original.line_ending,
        }
    }

    fn fold(&self, raw: &str) -> String {
        fold_vcard_line(raw, self.line_ending)
    }

    fn replace_or_insert_single(&mut self, prop_name: &str, replacement: Option<String>) {
        let mut replaced_first = false;
        for (idx, line) in self.lines.iter().enumerate() {
            if line.name == prop_name {
                if !replaced_first {
                    self.slots[idx] = replacement.clone();
                    replaced_first = true;
                } else {
                    self.slots[idx] = None;
                }
            }
        }
        if !replaced_first && let Some(new_line) = replacement {
            self.insertions.push(new_line);
        }
    }

    fn patch_multi_valued(
        &mut self,
        group_labels: &HashMap<String, String>,
        prop_name: &str,
        target_vals: &[&ContactValueLine],
    ) {
        let prop_entries: Vec<(usize, Option<ContactValueLine>)> = self
            .lines
            .iter()
            .enumerate()
            .filter(|(_, l)| l.name == prop_name)
            .map(|(idx, l)| (idx, raw_line_to_contact_value(l, group_labels)))
            .collect();

        let mut unmatched_targets = vec![true; target_vals.len()];
        let mut kept_indices = HashSet::new();

        for (line_idx, parsed_val) in &prop_entries {
            if let Some(base_val) = parsed_val
                && let Some(t_idx) = target_vals
                    .iter()
                    .enumerate()
                    .position(|(ti, tv)| unmatched_targets[ti] && values_equal(base_val, tv))
            {
                unmatched_targets[t_idx] = false;
                kept_indices.insert(*line_idx);
            } else {
                self.slots[*line_idx] = None;
                if let Some(group) = &self.lines[*line_idx].group {
                    self.removed_groups.insert(group.to_ascii_uppercase());
                }
            }
        }

        let mut vacate_iter = prop_entries
            .iter()
            .map(|(idx, _)| *idx)
            .filter(|idx| !kept_indices.contains(idx));

        for (ti, tv) in target_vals.iter().enumerate() {
            if !unmatched_targets[ti] {
                continue;
            }
            let formatted = self.fold(&format_value_line(tv, self.version));
            if let Some(slot_idx) = vacate_iter.next() {
                self.slots[slot_idx] = Some(formatted);
            } else {
                self.insertions.push(formatted);
            }
        }
    }

    /// Removes orphaned `ITEMn.X-ABLabel` lines only when no untouched original line
    /// in that group still survives verbatim.
    fn prune_orphaned_group_labels(&mut self) {
        if self.removed_groups.is_empty() {
            return;
        }
        let surviving_groups: HashSet<String> = self
            .lines
            .iter()
            .enumerate()
            .filter(|(idx, l)| {
                l.name != "X-ABLABEL" && self.slots[*idx].as_deref() == Some(l.raw_text.as_str())
            })
            .filter_map(|(_, l)| l.group.as_ref().map(|g| g.to_ascii_uppercase()))
            .collect();

        for (idx, line) in self.lines.iter().enumerate() {
            if line.name == "X-ABLABEL"
                && let Some(group) = &line.group
            {
                let upper = group.to_ascii_uppercase();
                if self.removed_groups.contains(&upper) && !surviving_groups.contains(&upper) {
                    self.slots[idx] = None;
                }
            }
        }
    }

    fn assemble(&self) -> String {
        let end_idx = self
            .lines
            .iter()
            .rposition(|l| l.name == "END")
            .unwrap_or(self.lines.len());

        let mut out = String::new();
        for (idx, slot) in self.slots.iter().enumerate() {
            if idx == end_idx {
                for ins in &self.insertions {
                    out.push_str(ins);
                    out.push_str(self.line_ending);
                }
            }
            if let Some(raw) = slot {
                out.push_str(raw);
                out.push_str(self.line_ending);
            }
        }
        if end_idx >= self.slots.len() {
            for ins in &self.insertions {
                out.push_str(ins);
                out.push_str(self.line_ending);
            }
        }
        out
    }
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
