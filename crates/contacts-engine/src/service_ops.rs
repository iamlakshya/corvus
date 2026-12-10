//! Extended [`ScopedContacts`] operations: ETag conflict resolution, EXIF-stripped
//! photo CAS, prospective learned mail contacts, autocomplete, and vCard import/export.

use bytes::Bytes;
use chrono::{DateTime, Utc};
use core_model::{
    AddressBookId, ContactConflict, ContactId, CorvusError, EmailAddress, LearnedContact,
    PermissionSet, SavedContact,
};
use engine::DriverCtx;

use crate::conflicts::{
    ConflictResolutionStrategy, ThreeWayMergeOutcome, apply_resolution, three_way_merge,
};
use crate::import_merge::{
    ImportMergeStrategy, ImportReport, export_contacts_vcf, import_vcf_stream,
    load_all_contacts_in_book,
};
use crate::learned::{
    AutocompleteCandidate, ingest_mail_interactions, normalize_email, promote_learned_to_saved,
    rank_autocomplete_candidates,
};
use crate::service::ScopedContacts;
use crate::vcard::{VcardParseLimits, VcardVersion};

impl ScopedContacts {
    // ---------------------------------------------------------------------
    // ETag 412 Conflict Handling & Resolution
    // ---------------------------------------------------------------------

    /// Reconciles an HTTP `412 Precondition Failed` ETag divergence via three-way merge.
    ///
    /// - If edits are disjoint, persists the auto-merged contact with `has_conflict = false`.
    /// - If conflicting edits exist, persists the [`ContactConflict`] and marks `has_conflict = true`.
    pub async fn handle_etag_conflict(
        &self,
        base: Option<&SavedContact>,
        local: &SavedContact,
        remote: &SavedContact,
    ) -> Result<ThreeWayMergeOutcome, CorvusError> {
        self.require_write(
            "contacts.conflict.evaluate",
            "contact",
            Some(&local.id.to_string()),
        )
        .await?;
        let existing = self.load_owned_contact(local.id).await?;
        let _ = self.load_writable_book(existing.address_book_id).await?;
        let mut pinned_local = local.clone();
        pinned_local.account_id = self.account.id;
        pinned_local.address_book_id = existing.address_book_id;
        pinned_local.created_at = existing.created_at;

        let now = Utc::now();
        let outcome = three_way_merge(base, &pinned_local, remote, now);
        match &outcome {
            ThreeWayMergeOutcome::CleanMerge { merged, .. } => {
                self.engine
                    .storage()
                    .contacts
                    .upsert_contact(merged)
                    .await?;
                let _ = self
                    .engine
                    .storage()
                    .contacts
                    .resolve_contact_conflict(merged.id)
                    .await?;
            }
            ThreeWayMergeOutcome::Conflict {
                conflict,
                merged_non_conflicting,
                ..
            } => {
                self.engine
                    .storage()
                    .contacts
                    .upsert_contact(merged_non_conflicting)
                    .await?;
                self.engine
                    .storage()
                    .contacts
                    .record_contact_conflict(conflict)
                    .await?;
                self.emit_event(
                    "contact.conflict_detected",
                    "contact",
                    &conflict.contact_id.to_string(),
                    serde_json::json!({
                        "contact_id": conflict.contact_id,
                        "local_etag": conflict.local_etag,
                        "remote_etag": conflict.remote_etag,
                    }),
                    now,
                )
                .await?;
            }
        }
        Ok(outcome)
    }

    pub async fn get_conflict(
        &self,
        contact_id: ContactId,
    ) -> Result<Option<ContactConflict>, CorvusError> {
        self.require_read(
            "contacts.conflict.get",
            "contact",
            Some(&contact_id.to_string()),
        )
        .await?;
        let _ = self.load_owned_contact(contact_id).await?;
        let conflict = self
            .engine
            .storage()
            .contacts
            .get_contact_conflict(contact_id)
            .await?;
        Ok(conflict)
    }

    pub async fn resolve_conflict(
        &self,
        contact_id: ContactId,
        strategy: ConflictResolutionStrategy,
        book_remote_id: Option<&str>,
    ) -> Result<SavedContact, CorvusError> {
        self.require_write(
            "contacts.conflict.resolve",
            "contact",
            Some(&contact_id.to_string()),
        )
        .await?;
        let existing = self.load_owned_contact(contact_id).await?;
        let _ = self.load_writable_book(existing.address_book_id).await?;
        let conflict = self
            .engine
            .storage()
            .contacts
            .get_contact_conflict(contact_id)
            .await?
            .filter(|c| c.account_id == self.account.id)
            .ok_or_else(|| CorvusError::NotFound {
                resource: "contact_conflict",
                id: contact_id.to_string(),
            })?;

        let now = Utc::now();
        let mut resolved = apply_resolution(&conflict, strategy, now);

        if let Some(driver) = self.engine.drivers().contacts_driver(self.account.id)
            && let Some(remote_book) = book_remote_id
        {
            let ctx = DriverCtx::new(self.account.id, self.engine.runtime().clone());
            let (_remote_id, etag) = driver.upsert_contact(&ctx, remote_book, &resolved).await?;
            if etag.is_some() {
                resolved.etag = etag;
            }
        }

        self.engine
            .storage()
            .contacts
            .upsert_contact(&resolved)
            .await?;
        let _ = self
            .engine
            .storage()
            .contacts
            .resolve_contact_conflict(contact_id)
            .await?;

        self.record_allowed_audit(
            "contacts.conflict.resolve",
            "contact",
            Some(&contact_id.to_string()),
            PermissionSet::CONTACTS_WRITE,
            now,
        )
        .await?;
        self.emit_event(
            "contact.conflict_resolved",
            "contact",
            &contact_id.to_string(),
            serde_json::json!({ "contact_id": contact_id, "etag": resolved.etag }),
            now,
        )
        .await?;

        Ok(resolved)
    }

    // ---------------------------------------------------------------------
    // Photos (EXIF-Stripped <= 1600px JPEG via mime-context + BlobCasStore)
    // ---------------------------------------------------------------------

    pub async fn set_contact_photo(
        &self,
        contact_id: ContactId,
        raw_photo_bytes: &[u8],
    ) -> Result<SavedContact, CorvusError> {
        self.require_write(
            "contacts.photo.set",
            "contact",
            Some(&contact_id.to_string()),
        )
        .await?;
        let mut contact = self.load_owned_contact(contact_id).await?;
        let _ = self.load_writable_book(contact.address_book_id).await?;
        let shrunk = mime_context::shrink_contact_photo(raw_photo_bytes).map_err(|err| {
            CorvusError::Validation {
                code: "contacts.invalid_photo".to_owned(),
                detail: err.to_string(),
            }
        })?;
        let meta = self
            .engine
            .storage()
            .blobs
            .put_bytes(Bytes::from(shrunk.bytes))
            .await?;
        let now = Utc::now();
        contact.photo_blob_sha256 = Some(meta.sha256);
        contact.updated_at = now;
        self.engine
            .storage()
            .contacts
            .upsert_contact(&contact)
            .await?;
        self.record_allowed_audit(
            "contacts.photo.set",
            "contact",
            Some(&contact_id.to_string()),
            PermissionSet::CONTACTS_WRITE,
            now,
        )
        .await?;
        Ok(contact)
    }

    pub async fn get_contact_photo(
        &self,
        contact_id: ContactId,
    ) -> Result<Option<Bytes>, CorvusError> {
        self.require_read(
            "contacts.photo.get",
            "contact",
            Some(&contact_id.to_string()),
        )
        .await?;
        let contact = self.load_owned_contact(contact_id).await?;
        let Some(sha256) = contact.photo_blob_sha256 else {
            return Ok(None);
        };
        let bytes = self.engine.storage().blobs.get_bytes(&sha256).await?;
        Ok(bytes)
    }

    // ---------------------------------------------------------------------
    // Learned Contacts, Autocomplete & Promotion
    // ---------------------------------------------------------------------

    pub async fn ingest_mail_interactions(
        &self,
        addresses: &[EmailAddress],
        is_outbound_send: bool,
        seen_at: DateTime<Utc>,
    ) -> Result<Vec<LearnedContact>, CorvusError> {
        self.require_write("contacts.learned.ingest", "account", None)
            .await?;
        ingest_mail_interactions(
            self.engine.storage().contacts.as_ref(),
            self.account.id,
            addresses,
            is_outbound_send,
            seen_at,
        )
        .await
    }

    pub async fn autocomplete(
        &self,
        query: &str,
        include_learned: bool,
        limit: usize,
    ) -> Result<Vec<AutocompleteCandidate>, CorvusError> {
        self.require_read("contacts.directory.search", "account", None)
            .await?;
        let fetch_limit = (limit.max(1) * 4).min(500) as u32;
        let contacts_store = self.engine.storage().contacts.as_ref();
        let account_ids = [self.account.id];
        let (saved, learned) = if include_learned {
            tokio::try_join!(
                contacts_store.search_contacts(&account_ids, query, fetch_limit),
                contacts_store.search_learned_contacts(&account_ids, query, fetch_limit),
            )?
        } else {
            (
                contacts_store
                    .search_contacts(&account_ids, query, fetch_limit)
                    .await?,
                Vec::new(),
            )
        };
        Ok(rank_autocomplete_candidates(
            query,
            &saved,
            &learned,
            Utc::now(),
            limit,
        ))
    }

    pub async fn promote_learned_contact(
        &self,
        email: &str,
        address_book_id: AddressBookId,
    ) -> Result<SavedContact, CorvusError> {
        self.require_write("contacts.learned.promote", "contact", Some(email))
            .await?;
        let _ = self.load_writable_book(address_book_id).await?;
        let normalized_email =
            normalize_email(email).unwrap_or_else(|| email.trim().to_ascii_lowercase());
        let learned = self
            .engine
            .storage()
            .contacts
            .get_learned_contact_by_email(self.account.id, &normalized_email)
            .await?
            .ok_or_else(|| CorvusError::NotFound {
                resource: "learned_contact",
                id: email.to_owned(),
            })?;
        let now = Utc::now();
        let saved = promote_learned_to_saved(&learned, address_book_id, now);
        self.engine
            .storage()
            .contacts
            .upsert_contact(&saved)
            .await?;
        self.record_allowed_audit(
            "contacts.learned.promote",
            "contact",
            Some(&saved.id.to_string()),
            PermissionSet::CONTACTS_WRITE,
            now,
        )
        .await?;
        Ok(saved)
    }

    // ---------------------------------------------------------------------
    // vCard 2.1–4.0 Import / Export
    // ---------------------------------------------------------------------

    pub async fn import_vcf(
        &self,
        address_book_id: AddressBookId,
        vcf_input: &str,
        strategy: ImportMergeStrategy,
    ) -> Result<ImportReport, CorvusError> {
        if strategy == ImportMergeStrategy::Preview {
            self.require_read(
                "contacts.import.preview",
                "address_book",
                Some(&address_book_id.to_string()),
            )
            .await?;
        } else {
            self.require_write(
                "contacts.import",
                "address_book",
                Some(&address_book_id.to_string()),
            )
            .await?;
        }
        if strategy == ImportMergeStrategy::Preview {
            let _ = self.load_owned_book(address_book_id).await?;
        } else {
            let _ = self.load_writable_book(address_book_id).await?;
        }

        let now = Utc::now();
        let report = import_vcf_stream(
            self.engine.storage().contacts.as_ref(),
            Some(self.engine.storage().blobs.as_ref()),
            self.account.id,
            address_book_id,
            vcf_input,
            strategy,
            &VcardParseLimits::default(),
            now,
        )
        .await
        .map_err(CorvusError::from)?;

        if strategy != ImportMergeStrategy::Preview {
            self.record_allowed_audit(
                "contacts.import",
                "address_book",
                Some(&address_book_id.to_string()),
                PermissionSet::CONTACTS_WRITE,
                now,
            )
            .await?;
            self.emit_event(
                "contact.imported",
                "address_book",
                &address_book_id.to_string(),
                serde_json::json!({
                    "created": report.created,
                    "merged": report.merged,
                    "overwritten": report.overwritten,
                    "skipped": report.skipped,
                    "failed": report.failed,
                }),
                now,
            )
            .await?;
        }

        Ok(report)
    }

    pub async fn export_vcf(
        &self,
        address_book_id: AddressBookId,
        version: VcardVersion,
    ) -> Result<String, CorvusError> {
        self.require_read(
            "contacts.export",
            "address_book",
            Some(&address_book_id.to_string()),
        )
        .await?;
        let _ = self.load_owned_book(address_book_id).await?;
        let all =
            load_all_contacts_in_book(self.engine.storage().contacts.as_ref(), address_book_id)
                .await
                .map_err(CorvusError::from)?;
        Ok(export_contacts_vcf(&all, version))
    }
}
