//! vCard 2.1–4.0 Bulk Import & Deduplicating Merge Engine + `.vcf` Export.
//!
//! - Parses multi-card `.vcf` streams bounded by [`VcardParseLimits`] against DoS.
//! - Deduplicates incoming contacts against existing address-book entries by
//!   canonical `UID`, canonical email, or canonical phone number (`>= 7` digits).
//! - Supports configurable strategies: `Preview`, `Skip`, `Overwrite`, `MergeValues`,
//!   and `Duplicate`.
//! - Normalizes embedded contact photos via [`mime_context::shrink_contact_photo`]
//!   (`<= 1600px` EXIF-stripped JPEG) and stores them in `BlobCasStore` when provided.

use std::collections::HashMap;

use bytes::Bytes;
use chrono::{DateTime, Utc};
use core_model::{
    AccountId, AddressBookId, ContactId, ContactImportMode, ContactValueKind, ContactValueLine,
    SavedContact,
};
use serde::{Deserialize, Serialize};
use storage_core::{BlobCasStore, ContactsStore};
use uuid::Uuid;

use crate::error::ContactsError;
use crate::learned::normalize_email;
use crate::vcard::{ParsedContact, VcardDocument, VcardParseLimits, VcardVersion};

/// Deduplication & merge strategy applied during bulk `.vcf` import.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportMergeStrategy {
    /// Dry-run preview: parses and reports duplicates without persisting any writes.
    Preview,
    /// Skip any incoming card that matches an existing contact.
    Skip,
    /// Replace matching existing contact fields with the incoming card (keeping its `ContactId`).
    Overwrite,
    /// Merge non-empty scalar fields, groups, and deduplicated `values` into the existing contact.
    MergeValues,
    /// Always create a new contact even when a duplicate exists.
    Duplicate,
}

impl From<ContactImportMode> for ImportMergeStrategy {
    fn from(mode: ContactImportMode) -> Self {
        match mode {
            ContactImportMode::Preview => Self::Preview,
            ContactImportMode::Skip => Self::Skip,
            ContactImportMode::Merge => Self::MergeValues,
            ContactImportMode::Duplicate => Self::Duplicate,
        }
    }
}

/// Per-card outcome recorded in [`ImportReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportItemOutcome {
    Created {
        index: usize,
        contact_id: ContactId,
        full_name: String,
    },
    Merged {
        index: usize,
        contact_id: ContactId,
        matched_by: String,
    },
    Overwritten {
        index: usize,
        contact_id: ContactId,
        matched_by: String,
    },
    Skipped {
        index: usize,
        existing_contact_id: ContactId,
        matched_by: String,
    },
    PreviewMatch {
        index: usize,
        existing_contact_id: Option<ContactId>,
        matched_by: Option<String>,
        full_name: String,
    },
    Failed {
        index: usize,
        reason: String,
    },
}

/// Detailed summary of a bulk vCard `.vcf` import operation.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ImportReport {
    pub total_cards: usize,
    pub created: usize,
    pub merged: usize,
    pub overwritten: usize,
    pub skipped: usize,
    pub failed: usize,
    pub photos_normalized: usize,
    pub outcomes: Vec<ImportItemOutcome>,
    pub imported_contacts: Vec<SavedContact>,
}

/// Canonicalizes a phone string into `+` (if present) plus ASCII digits, returning
/// `None` if fewer than 7 digits remain (avoiding false dedup on short extensions).
#[must_use]
pub fn canonicalize_phone(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let has_plus = trimmed.starts_with('+');
    let digits: String = trimmed.chars().filter(char::is_ascii_digit).collect();
    if digits.len() < 7 {
        return None;
    }
    if has_plus {
        Some(format!("+{digits}"))
    } else {
        Some(digits)
    }
}

/// Bulk-imports a multi-card vCard 2.1–4.0 `.vcf` stream into `address_book_id` with
/// deduplication, configurable merge strategy, and EXIF-stripping photo normalization.
#[allow(clippy::too_many_arguments)]
pub async fn import_vcf_stream(
    contacts_store: &dyn ContactsStore,
    blob_store: Option<&dyn BlobCasStore>,
    account_id: AccountId,
    address_book_id: AddressBookId,
    vcf_input: &str,
    strategy: ImportMergeStrategy,
    limits: &VcardParseLimits,
    now: DateTime<Utc>,
) -> Result<ImportReport, ContactsError> {
    let docs = VcardDocument::parse_many(vcf_input, limits)?;
    let existing = load_all_contacts_in_book(contacts_store, address_book_id).await?;
    let mut index = DedupIndex::from_contacts(existing);

    let mut report = ImportReport {
        total_cards: docs.len(),
        ..ImportReport::default()
    };

    for (card_idx, doc) in docs.iter().enumerate() {
        let mut parsed: ParsedContact = match doc.to_saved_contact(account_id, address_book_id, now)
        {
            Ok(p) => p,
            Err(err) => {
                report.failed += 1;
                report.outcomes.push(ImportItemOutcome::Failed {
                    index: card_idx,
                    reason: err.to_string(),
                });
                continue;
            }
        };

        // Normalize embedded photo via `mime_context::shrink_contact_photo` (<= 1600px EXIF-stripped JPEG).
        if let Some(raw_photo) = &parsed.raw_photo {
            match mime_context::shrink_contact_photo(raw_photo) {
                Ok(shrunk) => {
                    report.photos_normalized += 1;
                    if strategy != ImportMergeStrategy::Preview
                        && let Some(cas) = blob_store
                    {
                        let meta =
                            cas.put_bytes(Bytes::from(shrunk.bytes))
                                .await
                                .map_err(|err| ContactsError::PhotoProcessing {
                                    detail: format!(
                                        "failed persisting normalized photo blob: {err}"
                                    ),
                                })?;
                        parsed.contact.photo_blob_sha256 = Some(meta.sha256);
                    }
                }
                Err(err) => {
                    tracing::warn!(card_idx, error = %err, "ignoring invalid embedded vCard photo");
                }
            }
        }

        let dup_match = index.find_match(&parsed.contact);

        match (strategy, dup_match) {
            (ImportMergeStrategy::Preview, Some((existing_id, matched_by))) => {
                report.outcomes.push(ImportItemOutcome::PreviewMatch {
                    index: card_idx,
                    existing_contact_id: Some(existing_id),
                    matched_by: Some(matched_by),
                    full_name: parsed.contact.full_name,
                });
            }
            (ImportMergeStrategy::Preview, None) => {
                report.outcomes.push(ImportItemOutcome::PreviewMatch {
                    index: card_idx,
                    existing_contact_id: None,
                    matched_by: None,
                    full_name: parsed.contact.full_name,
                });
            }
            (ImportMergeStrategy::Skip, Some((existing_id, matched_by))) => {
                report.skipped += 1;
                report.outcomes.push(ImportItemOutcome::Skipped {
                    index: card_idx,
                    existing_contact_id: existing_id,
                    matched_by,
                });
            }
            (ImportMergeStrategy::Overwrite, Some((existing_id, matched_by))) => {
                let mut updated = parsed.contact;
                if let Some(prev) = index.get(existing_id) {
                    updated.id = prev.id;
                    updated.created_at = prev.created_at;
                    updated.etag = prev.etag.clone();
                } else {
                    updated.id = existing_id;
                }
                updated.updated_at = now;
                contacts_store
                    .upsert_contact(&updated)
                    .await
                    .map_err(|e| ContactsError::Corvus(e.into()))?;
                index.upsert(updated.clone());
                report.overwritten += 1;
                report.outcomes.push(ImportItemOutcome::Overwritten {
                    index: card_idx,
                    contact_id: updated.id,
                    matched_by,
                });
                report.imported_contacts.push(updated);
            }
            (ImportMergeStrategy::MergeValues, Some((existing_id, matched_by))) => {
                let merged = if let Some(prev) = index.get(existing_id) {
                    merge_contact_values(prev, &parsed.contact, now)
                } else {
                    parsed.contact
                };
                contacts_store
                    .upsert_contact(&merged)
                    .await
                    .map_err(|e| ContactsError::Corvus(e.into()))?;
                index.upsert(merged.clone());
                report.merged += 1;
                report.outcomes.push(ImportItemOutcome::Merged {
                    index: card_idx,
                    contact_id: merged.id,
                    matched_by,
                });
                report.imported_contacts.push(merged);
            }
            (ImportMergeStrategy::Duplicate, _) | (_, None) => {
                let mut created = parsed.contact;
                if strategy == ImportMergeStrategy::Duplicate {
                    created.id = ContactId::new_v7();
                    created.uid = Uuid::now_v7().to_string();
                }
                contacts_store
                    .upsert_contact(&created)
                    .await
                    .map_err(|e| ContactsError::Corvus(e.into()))?;
                index.upsert(created.clone());
                report.created += 1;
                report.outcomes.push(ImportItemOutcome::Created {
                    index: card_idx,
                    contact_id: created.id,
                    full_name: created.full_name.clone(),
                });
                report.imported_contacts.push(created);
            }
        }
    }

    Ok(report)
}

/// Exports a slice of [`SavedContact`]s as a concatenated `.vcf` stream.
#[must_use]
pub fn export_contacts_vcf(contacts: &[SavedContact], version: VcardVersion) -> String {
    let mut out = String::new();
    for contact in contacts {
        out.push_str(&VcardDocument::from_saved_contact(contact, None, version));
    }
    out
}

/// Merges `incoming` fields into `existing` without clobbering populated existing scalars
/// and deduplicating multi-valued `values` and `groups`.
#[must_use]
pub fn merge_contact_values(
    existing: &SavedContact,
    incoming: &SavedContact,
    now: DateTime<Utc>,
) -> SavedContact {
    let mut out = existing.clone();
    if out.full_name.trim().is_empty() && !incoming.full_name.trim().is_empty() {
        out.full_name = incoming.full_name.clone();
    }
    if out.given_name.is_none() {
        out.given_name = incoming.given_name.clone();
    }
    if out.family_name.is_none() {
        out.family_name = incoming.family_name.clone();
    }
    if out.nickname.is_none() {
        out.nickname = incoming.nickname.clone();
    }
    if out.organization.is_none() {
        out.organization = incoming.organization.clone();
    }
    if out.title.is_none() {
        out.title = incoming.title.clone();
    }
    match (&out.notes, &incoming.notes) {
        (None, Some(n)) => out.notes = Some(n.clone()),
        (Some(existing_note), Some(inc_note))
            if !existing_note.contains(inc_note.as_str()) && !inc_note.trim().is_empty() =>
        {
            out.notes = Some(format!("{existing_note}\n{inc_note}"));
        }
        _ => {}
    }
    if out.photo_blob_sha256.is_none() {
        out.photo_blob_sha256 = incoming.photo_blob_sha256.clone();
    }

    for g in &incoming.groups {
        if !out
            .groups
            .iter()
            .any(|eg| eg.trim().eq_ignore_ascii_case(g.trim()))
        {
            out.groups.push(g.clone());
        }
    }

    for v in &incoming.values {
        if !has_equivalent_value(&out.values, v) {
            out.values.push(v.clone());
        }
    }

    out.updated_at = now;
    out
}

fn has_equivalent_value(existing: &[ContactValueLine], candidate: &ContactValueLine) -> bool {
    existing.iter().any(|e| {
        if e.kind != candidate.kind {
            return false;
        }
        match e.kind {
            ContactValueKind::Email => {
                match (normalize_email(&e.value), normalize_email(&candidate.value)) {
                    (Some(a), Some(b)) => a == b,
                    _ => e.value.trim().eq_ignore_ascii_case(candidate.value.trim()),
                }
            }
            ContactValueKind::Phone => {
                match (
                    canonicalize_phone(&e.value),
                    canonicalize_phone(&candidate.value),
                ) {
                    (Some(a), Some(b)) => a == b,
                    _ => e.value.trim().eq_ignore_ascii_case(candidate.value.trim()),
                }
            }
            _ => e.value.trim().eq_ignore_ascii_case(candidate.value.trim()),
        }
    })
}

pub(crate) async fn load_all_contacts_in_book(
    store: &dyn ContactsStore,
    address_book_id: AddressBookId,
) -> Result<Vec<SavedContact>, ContactsError> {
    let mut all = Vec::new();
    let mut cursor = None;
    for _ in 0..1_000 {
        let page = store
            .list_contacts(address_book_id, 500, cursor.as_ref())
            .await
            .map_err(|e| ContactsError::Corvus(e.into()))?;
        all.extend(page.items);
        if page.next_cursor.is_none() {
            break;
        }
        cursor = page.next_cursor;
    }
    Ok(all)
}

struct DedupIndex {
    contacts: HashMap<ContactId, SavedContact>,
    by_uid: HashMap<String, ContactId>,
    by_email: HashMap<String, ContactId>,
    by_phone: HashMap<String, ContactId>,
}

impl DedupIndex {
    fn from_contacts(contacts: Vec<SavedContact>) -> Self {
        let mut idx = Self {
            contacts: HashMap::new(),
            by_uid: HashMap::new(),
            by_email: HashMap::new(),
            by_phone: HashMap::new(),
        };
        for c in contacts {
            idx.upsert(c);
        }
        idx
    }

    fn get(&self, id: ContactId) -> Option<&SavedContact> {
        self.contacts.get(&id)
    }

    fn upsert(&mut self, contact: SavedContact) {
        let id = contact.id;
        let uid_key = contact.uid.trim().to_ascii_lowercase();
        if !uid_key.is_empty() {
            self.by_uid.insert(uid_key, id);
        }
        for v in &contact.values {
            match v.kind {
                ContactValueKind::Email => {
                    if let Some(em) = normalize_email(&v.value) {
                        self.by_email.insert(em, id);
                    }
                }
                ContactValueKind::Phone => {
                    if let Some(ph) = canonicalize_phone(&v.value) {
                        self.by_phone.insert(ph, id);
                    }
                }
                _ => {}
            }
        }
        self.contacts.insert(id, contact);
    }

    fn find_match(&self, incoming: &SavedContact) -> Option<(ContactId, String)> {
        let uid_key = incoming.uid.trim().to_ascii_lowercase();
        if !uid_key.is_empty()
            && let Some(&id) = self.by_uid.get(&uid_key)
        {
            return Some((id, format!("uid:{uid_key}")));
        }
        for v in &incoming.values {
            if v.kind == ContactValueKind::Email
                && let Some(em) = normalize_email(&v.value)
                && let Some(&id) = self.by_email.get(&em)
            {
                return Some((id, format!("email:{em}")));
            }
        }
        for v in &incoming.values {
            if v.kind == ContactValueKind::Phone
                && let Some(ph) = canonicalize_phone(&v.value)
                && let Some(&id) = self.by_phone.get(&ph)
            {
                return Some((id, format!("phone:{ph}")));
            }
        }
        None
    }
}
