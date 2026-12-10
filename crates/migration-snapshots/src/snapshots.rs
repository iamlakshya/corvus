//! Portable SHA-256 manifest-verified DB + CAS backup & restore snapshots.
//!
//! Exports logical database records (profiles, accounts, bindings, MTA relays,
//! principals, containers, labels, identities, signatures, templates, blocked
//! senders, threads, messages, message bodies, drafts, attachment metadata, and
//! locators) as deterministic JSONL alongside content-addressed CAS blobs,
//! protected by a SHA-256 [`SnapshotManifest`] with strict path-traversal and
//! integrity verification before any restore mutation occurs.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use bytes::Bytes;
use chrono::{DateTime, Utc};
use core_model::{
    AccountId, AttachmentMeta, ConnectedAccount, Container, Draft, EmailTemplate, EndpointBinding,
    Label, Message, MessageBody, MtaRelay, Principal, Profile, SenderIdentity, Signature, Thread,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use storage_core::{LocatorRecord, MessageListFilter, StorageBundle, ThreadListFilter};

use crate::MigrationError;

/// Snapshot container format version.
pub const SNAPSHOT_FORMAT_VERSION: u32 = 1;

/// Logical Corvus schema version recorded in every snapshot manifest.
pub const SNAPSHOT_SCHEMA_VERSION: u32 = 1;

/// Filename of the snapshot manifest JSON inside the snapshot directory.
pub const MANIFEST_FILENAME: &str = "manifest.json";

/// Filename of the logical JSONL database export inside the snapshot directory.
pub const DB_EXPORT_FILENAME: &str = "db_export.jsonl";

/// Manifest entry verifying a single content-addressed CAS blob in the snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotBlobEntry {
    pub sha256: String,
    pub relative_path: String,
    pub size_bytes: u64,
}

/// Portable integrity manifest written alongside `db_export.jsonl` and `blobs/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotManifest {
    pub format_version: u32,
    pub schema_version: u32,
    pub created_at: DateTime<Utc>,
    pub db_export_file: String,
    pub db_export_sha256: String,
    pub total_records: usize,
    pub total_blob_bytes: u64,
    pub blobs: Vec<SnapshotBlobEntry>,
}

/// Summary returned after verifying and restoring a snapshot into a [`StorageBundle`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreSummary {
    pub records_restored: usize,
    pub blobs_restored: usize,
    pub blob_bytes_restored: u64,
}

/// Tagged logical JSONL database record serialized inside `db_export.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum SnapshotRecord {
    Profile(Profile),
    Account(ConnectedAccount),
    Binding(EndpointBinding),
    MtaRelay(MtaRelay),
    Principal(Principal),
    Container(Container),
    Label(Label),
    SenderIdentity(SenderIdentity),
    Signature(Signature),
    Template(EmailTemplate),
    BlockedSender {
        account_id: AccountId,
        address: String,
    },
    Thread(Thread),
    Message(Box<Message>),
    MessageBody(MessageBody),
    Draft(Draft),
    AttachmentMeta(AttachmentMeta),
    Locator(LocatorRecord),
}

/// Exports all logical DB records and referenced CAS blobs from `storage` into `dest_dir`.
pub async fn export_snapshot(
    storage: &StorageBundle,
    dest_dir: &Path,
) -> Result<SnapshotManifest, MigrationError> {
    export_snapshot_with_extra_blobs(storage, dest_dir, &[]).await
}

/// Exports a full DB + CAS snapshot while also including any caller-specified
/// additional CAS `extra_blob_sha256s` (e.g. raw MIME or approval payloads).
pub async fn export_snapshot_with_extra_blobs(
    storage: &StorageBundle,
    dest_dir: &Path,
    extra_blob_sha256s: &[String],
) -> Result<SnapshotManifest, MigrationError> {
    tokio::fs::create_dir_all(dest_dir).await?;

    let mut records: Vec<SnapshotRecord> = Vec::new();
    let mut referenced_blobs: BTreeSet<String> = extra_blob_sha256s
        .iter()
        .filter(|h| is_valid_sha256_hex(h))
        .cloned()
        .collect();

    // 1. Profiles, Accounts, Bindings, MTA Relays, Principals
    for profile in storage.accounts.list_profiles().await? {
        records.push(SnapshotRecord::Profile(profile));
    }

    let accounts = storage.accounts.list_accounts(None).await?;
    for account in &accounts {
        records.push(SnapshotRecord::Account(account.clone()));
    }

    for account in &accounts {
        for binding in storage
            .accounts
            .list_bindings_for_account(account.id)
            .await?
        {
            records.push(SnapshotRecord::Binding(binding));
        }
    }

    for relay in storage.accounts.list_mta_relays().await? {
        records.push(SnapshotRecord::MtaRelay(relay));
    }

    for principal in storage.accounts.list_principals().await? {
        records.push(SnapshotRecord::Principal(principal));
    }

    // Global templates (account_id = None)
    for tpl in storage.mail.list_templates(None).await? {
        if tpl.account_id.is_none() {
            records.push(SnapshotRecord::Template(tpl));
        }
    }

    // 2. Per-account mail entities
    for account in &accounts {
        for container in storage.mail.list_containers(account.id).await? {
            records.push(SnapshotRecord::Container(container));
        }
        for label in storage.mail.list_labels(account.id).await? {
            records.push(SnapshotRecord::Label(label));
        }
        for identity in storage.mail.list_sender_identities(account.id).await? {
            records.push(SnapshotRecord::SenderIdentity(identity));
        }
        for sig in storage.mail.list_signatures(account.id).await? {
            records.push(SnapshotRecord::Signature(sig));
        }
        for tpl in storage.mail.list_templates(Some(account.id)).await? {
            if tpl.account_id == Some(account.id) {
                records.push(SnapshotRecord::Template(tpl));
            }
        }
        for blocked in storage.mail.list_blocked_senders(account.id).await? {
            records.push(SnapshotRecord::BlockedSender {
                account_id: account.id,
                address: blocked,
            });
        }

        // Paginate all threads for this account
        let mut thread_cursor = None;
        loop {
            let page = storage
                .mail
                .list_threads(&ThreadListFilter {
                    account_ids: vec![account.id],
                    limit: 500,
                    cursor: thread_cursor.clone(),
                    ..ThreadListFilter::default()
                })
                .await?;
            for thread in page.items {
                records.push(SnapshotRecord::Thread(thread));
            }
            if page.next_cursor.is_none() {
                break;
            }
            thread_cursor = page.next_cursor;
        }

        // Paginate all messages, bodies, attachments, and locators for this account
        let mut msg_cursor = None;
        loop {
            let page = storage
                .mail
                .list_messages(&MessageListFilter {
                    account_ids: vec![account.id],
                    include_virtual: true,
                    limit: 500,
                    cursor: msg_cursor.clone(),
                    ..MessageListFilter::default()
                })
                .await?;
            for msg in page.items {
                let msg_id = msg.id;
                records.push(SnapshotRecord::Message(Box::new(msg)));

                if let Some(body) = storage.mail.get_message_body(msg_id).await? {
                    records.push(SnapshotRecord::MessageBody(body));
                }

                for att in storage.mail.list_attachments_for_message(msg_id).await? {
                    if let Some(sha) = &att.blob_sha256
                        && is_valid_sha256_hex(sha)
                    {
                        referenced_blobs.insert(sha.clone());
                    }
                    records.push(SnapshotRecord::AttachmentMeta(att));
                }

                if let Some(loc) = storage
                    .mail
                    .get_locator_by_entity(
                        account.id,
                        storage_core::LocatorKind::Message,
                        &msg_id.to_string(),
                    )
                    .await?
                {
                    if let Some(sec) = &loc.secondary_key
                        && is_valid_sha256_hex(sec)
                    {
                        referenced_blobs.insert(sec.clone());
                    }
                    records.push(SnapshotRecord::Locator(loc));
                }
            }
            if page.next_cursor.is_none() {
                break;
            }
            msg_cursor = page.next_cursor;
        }

        // Drafts + draft attachments
        for draft in storage.mail.list_drafts(account.id).await? {
            let draft_id = draft.id;
            records.push(SnapshotRecord::Draft(draft));
            for att in storage.mail.list_attachments_for_draft(draft_id).await? {
                if let Some(sha) = &att.blob_sha256
                    && is_valid_sha256_hex(sha)
                {
                    referenced_blobs.insert(sha.clone());
                }
                records.push(SnapshotRecord::AttachmentMeta(att));
            }
        }
    }

    // Write `db_export.jsonl` and hash it deterministically.
    let mut jsonl_bytes = Vec::new();
    for rec in &records {
        serde_json::to_writer(&mut jsonl_bytes, rec)?;
        jsonl_bytes.push(b'\n');
    }
    let db_export_sha256 = sha256_hex(&jsonl_bytes);
    tokio::fs::write(dest_dir.join(DB_EXPORT_FILENAME), &jsonl_bytes).await?;

    // Export all referenced CAS blobs into `blobs/<ab>/<cd>/<sha256>`.
    let mut blob_entries = Vec::new();
    let mut total_blob_bytes = 0u64;
    for sha in referenced_blobs {
        let Some(data) = storage.blobs.get_bytes(&sha).await? else {
            continue;
        };
        let actual_sha = sha256_hex(&data);
        if actual_sha != sha {
            return Err(MigrationError::ChecksumMismatch {
                target: format!("cas_blob:{sha}"),
                expected: sha,
                actual: actual_sha,
            });
        }
        let rel_path = format!("blobs/{}/{}/{}", &sha[0..2], &sha[2..4], sha);
        let full_path = resolve_safe_snapshot_path(dest_dir, &rel_path)?;
        if let Some(parent) = full_path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        tokio::fs::write(&full_path, &data).await?;
        let size_bytes = data.len() as u64;
        total_blob_bytes = total_blob_bytes.saturating_add(size_bytes);
        blob_entries.push(SnapshotBlobEntry {
            sha256: sha,
            relative_path: rel_path,
            size_bytes,
        });
    }

    let manifest = SnapshotManifest {
        format_version: SNAPSHOT_FORMAT_VERSION,
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        created_at: Utc::now(),
        db_export_file: DB_EXPORT_FILENAME.to_owned(),
        db_export_sha256,
        total_records: records.len(),
        total_blob_bytes,
        blobs: blob_entries,
    };

    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    tokio::fs::write(dest_dir.join(MANIFEST_FILENAME), &manifest_bytes).await?;
    Ok(manifest)
}

/// Verifies `manifest.json`, rejects any path traversal, and validates SHA-256
/// checksums for `db_export.jsonl` and every CAS blob in `snapshot_dir`.
pub async fn verify_snapshot(snapshot_dir: &Path) -> Result<SnapshotManifest, MigrationError> {
    let manifest_bytes = tokio::fs::read(snapshot_dir.join(MANIFEST_FILENAME)).await?;
    let manifest: SnapshotManifest = serde_json::from_slice(&manifest_bytes)?;

    if manifest.format_version != SNAPSHOT_FORMAT_VERSION {
        return Err(MigrationError::UnsupportedSnapshotVersion {
            version: manifest.format_version,
        });
    }

    let db_path = resolve_safe_snapshot_path(snapshot_dir, &manifest.db_export_file)?;
    let db_bytes = tokio::fs::read(&db_path).await?;
    let actual_db_sha = sha256_hex(&db_bytes);
    if actual_db_sha != manifest.db_export_sha256 {
        return Err(MigrationError::ChecksumMismatch {
            target: manifest.db_export_file,
            expected: manifest.db_export_sha256,
            actual: actual_db_sha,
        });
    }

    for entry in &manifest.blobs {
        if !is_valid_sha256_hex(&entry.sha256) {
            return Err(MigrationError::InvalidFormat(format!(
                "invalid blob sha256 '{}' in manifest",
                entry.sha256
            )));
        }
        let blob_path = resolve_safe_snapshot_path(snapshot_dir, &entry.relative_path)?;
        let blob_bytes = tokio::fs::read(&blob_path).await?;
        let actual_blob_sha = sha256_hex(&blob_bytes);
        if actual_blob_sha != entry.sha256 {
            return Err(MigrationError::ChecksumMismatch {
                target: entry.relative_path.clone(),
                expected: entry.sha256.clone(),
                actual: actual_blob_sha,
            });
        }
    }

    Ok(manifest)
}

/// Verifies snapshot integrity fail-closed, then restores all CAS blobs and
/// logical DB records into `storage`.
pub async fn restore_snapshot(
    storage: &StorageBundle,
    snapshot_dir: &Path,
) -> Result<RestoreSummary, MigrationError> {
    let manifest = verify_snapshot(snapshot_dir).await?;
    let mut summary = RestoreSummary::default();

    // 1. Restore verified CAS blobs first so restored attachment/message references resolve immediately.
    for entry in &manifest.blobs {
        let blob_path = resolve_safe_snapshot_path(snapshot_dir, &entry.relative_path)?;
        let bytes = tokio::fs::read(&blob_path).await?;
        let len = bytes.len() as u64;
        let meta = storage.blobs.put_bytes(Bytes::from(bytes)).await?;
        if meta.sha256 != entry.sha256 {
            return Err(MigrationError::ChecksumMismatch {
                target: entry.relative_path.clone(),
                expected: entry.sha256.clone(),
                actual: meta.sha256,
            });
        }
        summary.blobs_restored += 1;
        summary.blob_bytes_restored = summary.blob_bytes_restored.saturating_add(len);
    }

    // 2. Replay logical DB JSONL records.
    let db_path = resolve_safe_snapshot_path(snapshot_dir, &manifest.db_export_file)?;
    let db_text = tokio::fs::read_to_string(&db_path).await?;
    for line in db_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let record: SnapshotRecord = serde_json::from_str(trimmed)?;
        apply_snapshot_record(storage, record).await?;
        summary.records_restored += 1;
    }

    Ok(summary)
}

async fn apply_snapshot_record(
    storage: &StorageBundle,
    record: SnapshotRecord,
) -> Result<(), MigrationError> {
    match record {
        SnapshotRecord::Profile(p) => storage.accounts.upsert_profile(&p).await?,
        SnapshotRecord::Account(a) => storage.accounts.upsert_account(&a).await?,
        SnapshotRecord::Binding(b) => storage.accounts.upsert_binding(&b).await?,
        SnapshotRecord::MtaRelay(r) => storage.accounts.upsert_mta_relay(&r).await?,
        SnapshotRecord::Principal(p) => storage.accounts.upsert_principal(&p).await?,
        SnapshotRecord::Container(c) => storage.mail.upsert_container(&c).await?,
        SnapshotRecord::Label(l) => storage.mail.upsert_label(&l).await?,
        SnapshotRecord::SenderIdentity(i) => storage.mail.upsert_sender_identity(&i).await?,
        SnapshotRecord::Signature(s) => storage.mail.upsert_signature(&s).await?,
        SnapshotRecord::Template(t) => storage.mail.upsert_template(&t).await?,
        SnapshotRecord::BlockedSender {
            account_id,
            address,
        } => {
            storage
                .mail
                .add_blocked_sender(account_id, &address)
                .await?;
        }
        SnapshotRecord::Thread(t) => storage.mail.upsert_thread(&t).await?,
        SnapshotRecord::Message(m) => storage.mail.upsert_message(&m).await?,
        SnapshotRecord::MessageBody(b) => storage.mail.upsert_message_body(&b).await?,
        SnapshotRecord::Draft(d) => storage.mail.upsert_draft(&d).await?,
        SnapshotRecord::AttachmentMeta(a) => storage.mail.upsert_attachment_meta(&a).await?,
        SnapshotRecord::Locator(l) => storage.mail.upsert_locator(&l).await?,
    }
    Ok(())
}

/// Validates `relative_path` against path traversal and resolves it inside `root`.
fn resolve_safe_snapshot_path(root: &Path, relative_path: &str) -> Result<PathBuf, MigrationError> {
    if relative_path.is_empty()
        || relative_path.contains('\0')
        || relative_path.starts_with('/')
        || relative_path.starts_with('\\')
    {
        return Err(MigrationError::PathTraversal {
            path: relative_path.to_owned(),
        });
    }
    let normalized = relative_path.replace('\\', "/");
    let mut joined = root.to_path_buf();
    for comp in Path::new(&normalized).components() {
        match comp {
            Component::Normal(part) => joined.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(MigrationError::PathTraversal {
                    path: relative_path.to_owned(),
                });
            }
        }
    }
    Ok(joined)
}

fn is_valid_sha256_hex(candidate: &str) -> bool {
    candidate.len() == 64 && candidate.bytes().all(|b| b.is_ascii_hexdigit())
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
